"""Core logic for the Telegram Download Manager Bot.

Flow: download link -> server -> split into Telegram-sized parts ->
parallel upload to Telegram storage -> auto-release server storage.
Export resends parts from Telegram + manifest + joiner, and the
original file is rebuilt and SHA-256 verified on the user's PC.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import mimetypes
import os
import re
import shutil
import sqlite3
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional, Protocol
from urllib.parse import unquote, urlparse

CHUNK = 8 * 1024 * 1024
DOWNLOAD_CHUNK = 1024 * 1024
DatabaseRow = sqlite3.Row | dict[str, Any]


def load_dotenv(path: Path = Path(".env")) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Config:
    api_id: int
    api_hash: str
    bot_token: str = ""
    session_string: str = ""  # optional userbot (Premium = 4GB parts)
    owner_id: int = 0
    storage_chat_id: int = 0
    work_dir: Path = Path("work")
    db_path: Path = Path("data/index.db")
    database_url: str = ""
    part_mib: int = 1900  # 3900 for Telegram Premium userbot
    upload_workers: int = 2  # 2-4 is the sweet spot on 2GB RAM
    aria2_connections: int = 16
    min_free_gb: float = 5.0
    # SHA-256 hash of the master admin recovery token (never the token itself)
    master_token_hash: str = ""
    admin_session_hours: float = 12.0
    virus_scan: bool = False
    virustotal_api_key: str = ""

    @classmethod
    def from_env(cls) -> "Config":
        load_dotenv()
        cfg = cls(
            api_id=int(os.environ["API_ID"]),
            api_hash=os.environ["API_HASH"],
            bot_token=os.getenv("BOT_TOKEN", ""),
            session_string=os.getenv("SESSION_STRING", ""),
            owner_id=int(os.getenv("OWNER_ID", "0")),
            storage_chat_id=int(os.getenv("STORAGE_CHAT_ID", "0")),
            work_dir=Path(os.getenv("WORK_DIR", "work")),
            db_path=Path(os.getenv("DB_PATH", "data/index.db")),
            database_url=os.getenv("DATABASE_URL", "").strip(),
            part_mib=int(os.getenv("PART_MIB", "1900")),
            upload_workers=max(1, min(4, int(os.getenv("UPLOAD_WORKERS", "2")))),
            aria2_connections=max(1, min(32, int(os.getenv("ARIA2_CONNECTIONS", "16")))),
            min_free_gb=float(os.getenv("MIN_FREE_GB", "5")),
            master_token_hash=os.getenv("MASTER_TOKEN_HASH", "").strip().lower(),
            admin_session_hours=float(os.getenv("ADMIN_SESSION_HOURS", "12")),
            virus_scan=os.getenv("VIRUS_SCAN", "0").lower() in ("1", "true", "yes"),
            virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
        )
        if not cfg.bot_token and not cfg.session_string:
            raise ValueError("Set BOT_TOKEN or SESSION_STRING in .env")
        if not cfg.owner_id or not cfg.storage_chat_id:
            raise ValueError("Set OWNER_ID and STORAGE_CHAT_ID in .env (use /id in the bot)")
        return cfg


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def progress_bar(done: int, total: int, width: int = 16) -> str:
    if total <= 0:
        position = (done // DOWNLOAD_CHUNK) % width
        return f"[{'░' * position}█{'░' * (width - position - 1)}] ?"
    ratio = max(0.0, min(1.0, done / total))
    filled = int(round(ratio * width))
    pct = int(ratio * 100)
    return f"[{'█' * filled}{'░' * (width - filled)}] {pct}%"


def sanitize_filename(name: str) -> str:
    name = unquote(name or "").strip()
    name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name)
    name = name.strip(" .").lstrip("._") or "download.bin"
    return name[:180]


def filename_from_url(url: str) -> str:
    path = urlparse(url).path
    return sanitize_filename(Path(path).name or "download.bin")


def infer_filename_extension(filename: str, content_type: str) -> str:
    if Path(filename).suffix:
        return filename
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type in ("text/html", "application/xhtml+xml"):
        return filename
    extension = mimetypes.guess_extension(media_type, strict=False)
    return sanitize_filename(filename + extension) if extension else filename


def validate_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only http/https download links are allowed")
    host = parsed.hostname.lower()
    if host in ("localhost",) or host.endswith(".local"):
        raise ValueError("Local addresses are blocked")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip and (ip.is_private or ip.is_loopback or ip.is_reserved or ip.is_link_local):
        raise ValueError("Private/reserved IP addresses are blocked")
    return url.strip()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while data := f.read(CHUNK):
            h.update(data)
    return h.hexdigest()


class Database:
    def __init__(self, path: Path, database_url: str = ""):
        self.is_postgres = bool(database_url.strip())
        if self.is_postgres:
            database_url = database_url.strip()
            if database_url.startswith("postgres://"):
                database_url = "postgresql://" + database_url[len("postgres://"):]
            if not database_url.startswith("postgresql://"):
                raise ValueError("DATABASE_URL must use the postgres:// or postgresql:// scheme.")
            try:
                import psycopg
                from psycopg.rows import dict_row
            except ImportError as exc:
                raise RuntimeError("PostgreSQL support requires psycopg; install the project requirements.") from exc
            self.conn = psycopg.connect(database_url, row_factory=dict_row)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.conn = sqlite3.connect(path, check_same_thread=False)
            self.conn.row_factory = sqlite3.Row

        id_type = "BIGSERIAL PRIMARY KEY" if self.is_postgres else "INTEGER PRIMARY KEY AUTOINCREMENT"
        integer_type = "BIGINT" if self.is_postgres else "INTEGER"
        schema = f"""
            CREATE TABLE IF NOT EXISTS files (
                id {id_type},
                name TEXT NOT NULL,
                source_url TEXT,
                size {integer_type} DEFAULT 0,
                sha256 TEXT,
                status TEXT DEFAULT 'queued',
                error TEXT,
                created_at {integer_type},
                completed_at {integer_type}
            );
            CREATE TABLE IF NOT EXISTS parts (
                id {id_type},
                file_id {integer_type} NOT NULL REFERENCES files(id),
                idx INTEGER NOT NULL,
                name TEXT NOT NULL,
                size {integer_type} NOT NULL,
                sha256 TEXT NOT NULL,
                tg_file_id TEXT,
                tg_message_id {integer_type},
                tg_chat_id {integer_type},
                status TEXT DEFAULT 'pending',
                UNIQUE(file_id, idx)
            );
            CREATE INDEX IF NOT EXISTS idx_files_sha ON files(sha256);
            CREATE INDEX IF NOT EXISTS idx_files_url ON files(source_url);
            CREATE TABLE IF NOT EXISTS users (
                telegram_id {integer_type} PRIMARY KEY,
                username TEXT,
                role TEXT DEFAULT 'user',      -- owner | admin | user
                status TEXT DEFAULT 'pending', -- pending | approved | banned
                password_hash TEXT,
                totp_secret TEXT,
                failed_logins INTEGER DEFAULT 0,
                locked_until {integer_type} DEFAULT 0,
                created_at {integer_type}
            );
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                telegram_id {integer_type} NOT NULL,
                expires_at {integer_type} NOT NULL
            );
            """
        if self.is_postgres:
            for statement in schema.split(";"):
                if statement.strip():
                    self.conn.execute(statement)
        else:
            self.conn.executescript(schema)
        self.conn.commit()

    def _execute(self, query: str, params: tuple = ()):
        if self.is_postgres:
            query = query.replace("?", "%s")
        return self.conn.execute(query, params)

    def create_file(self, name: str, source_url: str) -> int:
        values = (name, source_url, "downloading", int(time.time()))
        if self.is_postgres:
            cur = self._execute(
                "INSERT INTO files(name, source_url, status, created_at) VALUES(?,?,?,?) RETURNING id",
                values,
            )
            file_id = cur.fetchone()["id"]
        else:
            cur = self._execute(
                "INSERT INTO files(name, source_url, status, created_at) VALUES(?,?,?,?)",
                values,
            )
            file_id = cur.lastrowid
        self.conn.commit()
        return int(file_id)

    def update_file(self, file_id: int, **fields) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self._execute(f"UPDATE files SET {cols} WHERE id=?",
                      (*fields.values(), file_id))
        self.conn.commit()

    def add_part(self, file_id: int, idx: int, name: str, size: int, sha: str) -> None:
        if self.is_postgres:
            self._execute(
                "INSERT INTO parts(file_id, idx, name, size, sha256, status)"
                " VALUES(?,?,?,?,?,'pending')"
                " ON CONFLICT(file_id, idx) DO UPDATE SET"
                " name=EXCLUDED.name, size=EXCLUDED.size, sha256=EXCLUDED.sha256,"
                " tg_file_id=NULL, tg_message_id=NULL, tg_chat_id=NULL, status='pending'",
                (file_id, idx, name, size, sha),
            )
        else:
            self._execute(
                "INSERT OR REPLACE INTO parts(file_id, idx, name, size, sha256, status)"
                " VALUES(?,?,?,?,?,'pending')",
                (file_id, idx, name, size, sha),
            )
        self.conn.commit()

    def mark_part_uploaded(self, file_id: int, idx: int, tg_file_id: str,
                           tg_message_id: int, tg_chat_id: int) -> None:
        self._execute(
            "UPDATE parts SET tg_file_id=?, tg_message_id=?, tg_chat_id=?,"
            " status='uploaded' WHERE file_id=? AND idx=?",
            (tg_file_id, tg_message_id, tg_chat_id, file_id, idx),
        )
        self.conn.commit()

    def get_file(self, file_id: int) -> Optional[DatabaseRow]:
        return self._execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()

    def get_parts(self, file_id: int) -> list[DatabaseRow]:
        return self._execute(
            "SELECT * FROM parts WHERE file_id=? ORDER BY idx", (file_id,)).fetchall()

    def list_files(self, limit: int = 20) -> list[DatabaseRow]:
        return self._execute(
            "SELECT * FROM files WHERE status='completed' ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()

    def search_files(self, query: str, limit: int = 20) -> list[DatabaseRow]:
        return self._execute(
            "SELECT * FROM files WHERE status='completed' AND name LIKE ?"
            " ORDER BY id DESC LIMIT ?",
            (f"%{query}%", limit)).fetchall()

    def find_by_url(self, url: str) -> Optional[DatabaseRow]:
        return self._execute(
            "SELECT * FROM files WHERE source_url=? AND status='completed'"
            " ORDER BY id DESC LIMIT 1", (url,)).fetchone()

    def find_by_hash(self, sha: str, exclude_id: int = -1) -> Optional[DatabaseRow]:
        return self._execute(
            "SELECT * FROM files WHERE sha256=? AND status='completed' AND id<>?"
            " ORDER BY id DESC LIMIT 1", (sha, exclude_id)).fetchone()

    def stats(self) -> dict:
        row = self._execute(
            "SELECT COUNT(*) AS files, COALESCE(SUM(size),0) AS bytes"
            " FROM files WHERE status='completed'").fetchone()
        parts = self._execute(
            "SELECT COUNT(*) AS c FROM parts WHERE status='uploaded'").fetchone()
        return {"files": row["files"], "bytes": row["bytes"], "parts": parts["c"]}

    # ----- users / admin -----
    def ensure_owner(self, owner_id: int) -> None:
        self._execute(
            "INSERT INTO users(telegram_id, role, status, created_at)"
            " VALUES(?, 'owner', 'approved', ?)"
            " ON CONFLICT(telegram_id) DO UPDATE SET role='owner', status='approved'",
            (owner_id, int(time.time())))
        self.conn.commit()

    def upsert_user(self, telegram_id: int, username: str | None) -> DatabaseRow:
        self._execute(
            "INSERT INTO users(telegram_id, username, created_at) VALUES(?,?,?)"
            " ON CONFLICT(telegram_id) DO UPDATE SET username=excluded.username",
            (telegram_id, username, int(time.time())))
        self.conn.commit()
        return self.get_user(telegram_id)

    def get_user(self, telegram_id: int) -> Optional[DatabaseRow]:
        return self._execute(
            "SELECT * FROM users WHERE telegram_id=?", (telegram_id,)).fetchone()

    def resolve_user_identifier(self, identifier: str) -> Optional[int]:
        value = identifier[1:] if identifier.startswith("@") else identifier
        if re.fullmatch(r"[0-9]{1,19}", value):
            user_id = int(value)
            return user_id if 0 < user_id <= 9_223_372_036_854_775_807 else None
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{4,31}", value):
            return None
        matches = self._execute(
            "SELECT telegram_id FROM users WHERE LOWER(username)=LOWER(?)",
            (value,)).fetchall()
        if len(matches) != 1:
            return None
        return int(matches[0]["telegram_id"])

    def list_users(self) -> list[DatabaseRow]:
        return self._execute(
            "SELECT * FROM users ORDER BY role, telegram_id").fetchall()

    def set_user(self, telegram_id: int, **fields) -> None:
        cols = ", ".join(f"{k}=?" for k in fields)
        self._execute(f"UPDATE users SET {cols} WHERE telegram_id=?",
                      (*fields.values(), telegram_id))
        self.conn.commit()

    def remove_user(self, telegram_id: int, owner_id: int) -> bool:
        if telegram_id == owner_id:
            return False  # owner can never be removed/banned
        cur = self._execute(
            "DELETE FROM users WHERE telegram_id=? AND role<>'owner'",
            (telegram_id,))
        self._execute("DELETE FROM admin_sessions WHERE telegram_id=?",
                      (telegram_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def create_session(self, token_hash: str, telegram_id: int,
                       expires_at: int) -> None:
        if self.is_postgres:
            self._execute(
                "INSERT INTO admin_sessions(token_hash, telegram_id, expires_at)"
                " VALUES(?,?,?) ON CONFLICT(token_hash) DO UPDATE SET"
                " telegram_id=EXCLUDED.telegram_id, expires_at=EXCLUDED.expires_at",
                (token_hash, telegram_id, expires_at))
        else:
            self._execute(
                "INSERT OR REPLACE INTO admin_sessions(token_hash, telegram_id,"
                " expires_at) VALUES(?,?,?)", (token_hash, telegram_id, expires_at))
        self.conn.commit()

    def session_user(self, token_hash: str) -> Optional[int]:
        row = self._execute(
            "SELECT telegram_id FROM admin_sessions"
            " WHERE token_hash=? AND expires_at>?", (token_hash, int(time.time()))
        ).fetchone()
        return int(row["telegram_id"]) if row else None

    def delete_sessions(self, telegram_id: int) -> None:
        self._execute("DELETE FROM admin_sessions WHERE telegram_id=?",
                      (telegram_id,))
        self.conn.commit()

    def manifest(self, file_id: int, *,
                 include_telegram_metadata: bool = True) -> dict:
        f = self.get_file(file_id)
        if not f:
            raise ValueError(f"No file with id {file_id}")
        return {
            "version": 1,
            "original_name": f["name"],
            "original_size": f["size"],
            "original_sha256": f["sha256"],
            "parts": [
                {
                    "index": p["idx"],
                    "name": p["name"],
                    "size": p["size"],
                    "sha256": p["sha256"],
                    **({
                        "telegram_file_id": p["tg_file_id"],
                        "telegram_message_id": p["tg_message_id"],
                        "telegram_chat_id": p["tg_chat_id"],
                    } if include_telegram_metadata else {}),
                }
                for p in self.get_parts(file_id)
            ],
        }


class Uploader(Protocol):
    async def upload_part(
        self, path: Path, caption: str,
        on_progress: Optional[Callable[[int, int], Awaitable[None]]] = None,
    ) -> dict:
        """Return {'file_id':..., 'message_id':..., 'chat_id':...}"""
        ...


ProgressCb = Callable[[str], Awaitable[None]]


async def _noop(_: str) -> None:
    return None


async def download_url(url: str, dest_dir: Path, cfg: Config,
                       progress: ProgressCb = _noop) -> Path:
    """Download with aria2 (segmented, fast) or httpx fallback."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    filename = filename_from_url(url)
    total = 0
    await progress(f"Downloading {filename}\n{progress_bar(0, total)}\n0 B")
    try:
        import httpx
        async with httpx.AsyncClient(follow_redirects=True, timeout=30) as client:
            head = await client.head(url)
            total = int(head.headers.get("content-length") or 0)
            disposition = head.headers.get("content-disposition", "")
            match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', disposition)
            if match:
                filename = sanitize_filename(match.group(1))
            elif head.url.path:
                filename = filename_from_url(str(head.url))
            filename = infer_filename_extension(
                filename, head.headers.get("content-type", ""))
    except Exception:
        pass

    free = shutil.disk_usage(dest_dir).free
    needed = total + int(cfg.min_free_gb * 1024 ** 3)
    if total and free < needed:
        raise ValueError(
            f"Not enough free space: need {human_size(needed)}, free {human_size(free)}")

    dest = dest_dir / filename
    aria2 = shutil.which("aria2c")
    aria2_err = ""
    if aria2:
        cmd = [
            aria2, f"-x{cfg.aria2_connections}", f"-s{cfg.aria2_connections}",
            "-k1M", "--continue=true", "--auto-file-renaming=false",
            "--allow-overwrite=true", "--file-allocation=none",
            "--user-agent=Mozilla/5.0",
            "--connect-timeout=15", "--timeout=30",
            "--max-tries=3", "--retry-wait=2",
            "--summary-interval=0", "-d", str(dest_dir), "-o", filename, url,
        ]
        await progress(
            f"Downloading {filename}\n{progress_bar(0, total)}\n0 B"
            + (f" / {human_size(total)}" if total else "")
        )
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        tail_chunks: list[bytes] = []

        async def _drain_stdout() -> None:
            assert proc.stdout is not None
            while True:
                chunk = await proc.stdout.read(4096)
                if not chunk:
                    break
                tail_chunks.append(chunk)
                if len(tail_chunks) > 16:
                    tail_chunks.pop(0)

        drain_task = asyncio.create_task(_drain_stdout())
        started_at = time.monotonic()
        try:
            while proc.returncode is None:
                await asyncio.sleep(2)
                if dest.exists():
                    done = dest.stat().st_size
                    bar = progress_bar(done, total)
                    size_txt = f"{human_size(done)} / {human_size(total)}" if total else human_size(done)
                    await progress(f"Downloading {filename}\n{bar}\n{size_txt}")
                else:
                    elapsed = int(time.monotonic() - started_at)
                    size_txt = f"\nExpected size: {human_size(total)}" if total else ""
                    await progress(
                        f"Connecting to {filename}\n"
                        f"Waiting for first bytes ({elapsed}s){size_txt}"
                    )
                if proc.returncode is not None:
                    break
                try:
                    await asyncio.wait_for(proc.wait(), timeout=0.1)
                except asyncio.TimeoutError:
                    pass
            await drain_task
        except asyncio.CancelledError:
            proc.kill()
            drain_task.cancel()
            raise
        if proc.returncode == 0 and dest.exists():
            size_now = dest.stat().st_size
            bar = progress_bar(size_now, total or size_now)
            await progress(f"Downloaded {filename}\n{bar}\n{human_size(size_now)}")
            return dest
        stdout_data = b"".join(tail_chunks)
        aria2_err = stdout_data.decode(errors="ignore").strip()[-300:] if stdout_data else f"exit {proc.returncode}"
        for p in (dest, dest_dir / f"{filename}.aria2"):
            if p.exists():
                p.unlink(missing_ok=True)

    import httpx
    try:
        headers = {"User-Agent": "Mozilla/5.0"}
        async with httpx.AsyncClient(follow_redirects=True, timeout=60, headers=headers) as client:
            async with client.stream("GET", url) as resp:
                resp.raise_for_status()
                disposition = resp.headers.get("content-disposition", "")
                match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', disposition)
                if match:
                    filename = sanitize_filename(match.group(1))
                elif resp.url.path:
                    filename = filename_from_url(str(resp.url))
                filename = infer_filename_extension(
                    filename, resp.headers.get("content-type", ""))
                dest = dest_dir / filename
                if not total:
                    total = int(resp.headers.get("content-length") or 0)
                await progress(
                    f"Downloading {filename}\n{progress_bar(0, total)}\n0 B"
                    + (f" / {human_size(total)}" if total else "")
                )
                done = 0
                with dest.open("wb") as out:
                    async for data in resp.aiter_bytes(DOWNLOAD_CHUNK):
                        out.write(data)
                        done += len(data)
                        bar = progress_bar(done, total)
                        size_txt = f"{human_size(done)} / {human_size(total)}" if total else human_size(done)
                        await progress(f"Downloading {filename}\n{bar}\n{size_txt}")
    except Exception as exc:
        if aria2_err:
            raise RuntimeError(f"Download failed ({exc}); aria2: {aria2_err}") from None
        raise
    if not dest.is_file() or dest.stat().st_size == 0:
        raise RuntimeError("Download produced no file")
    return dest


def available_video_heights(info: dict) -> list[int]:
    heights = {
        int(item["height"])
        for item in info.get("formats", [])
        if item.get("height")
        and item.get("vcodec") != "none"
        and str(item["height"]).isdigit()
    }
    return sorted(heights, reverse=True)


def video_format_selector(height: int | None = None) -> str:
    if height is None:
        return "bestvideo+bestaudio/best"
    if height <= 0:
        raise ValueError("Video height must be positive")
    return (f"bestvideo[height<={height}]+bestaudio/"
            f"best[height<={height}]")


class VideoInspectionError(RuntimeError):
    pass


def safe_video_error_message(error: str) -> str:
    lowered = error.lower()
    if "cookie" in lowered or "sign in to confirm" in lowered \
            or "not a bot" in lowered:
        return (
            "This source requires sign-in or bot verification. The bot does "
            "not accept browser cookies. Try a public video that works "
            "without signing in, or use a direct media link.")
    return re.sub(r"https?://\S+", "[source URL]", error)[:500]


def _extract_video_info(url: str) -> dict | None:
    from yt_dlp import YoutubeDL  # type: ignore[reportMissingModuleSource]
    from yt_dlp.utils import (  # type: ignore[reportMissingModuleSource]
        DownloadError, UnsupportedError)

    options = {
        "quiet": True,
        "no_warnings": True,
        "skip_download": True,
        "noplaylist": True,
        "socket_timeout": 20,
        "retries": 1,
    }
    try:
        with YoutubeDL(options) as ydl:
            info = ydl.extract_info(url, download=False)
    except UnsupportedError:
        return None
    except DownloadError as exc:
        raise VideoInspectionError(safe_video_error_message(str(exc))) from exc
    return info if isinstance(info, dict) and available_video_heights(info) else None


async def inspect_video_url(url: str) -> dict | None:
    return await asyncio.to_thread(_extract_video_info, url)


async def download_video_url(
    url: str,
    dest_dir: Path,
    format_selector: str,
    output_name: str,
    progress: ProgressCb = _noop,
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    stem = sanitize_filename(output_name).replace("%", "_")[:160]
    template = str(dest_dir / f"{stem}.%(ext)s")
    await progress(f"Downloading video: {stem}\n{progress_bar(0, 0)}")
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "yt_dlp", "--newline", "--no-playlist",
        "--no-warnings", "--no-write-subs", "--no-write-thumbnail",
        "--format", format_selector, "--output", template, url,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    output_tail: list[str] = []
    try:
        assert proc.stdout is not None
        while True:
            line = await proc.stdout.readline()
            if not line:
                break
            text = line.decode(errors="replace").strip()
            if text:
                output_tail.append(text)
                if len(output_tail) > 20:
                    output_tail.pop(0)
            match = re.search(r"\[download\]\s+([\d.]+)%", text)
            if match:
                percent = min(100.0, float(match.group(1)))
                await progress(
                    f"Downloading video: {stem}\n"
                    f"{progress_bar(int(percent * 10), 1000)}\n{percent:.1f}%")
        return_code = await proc.wait()
    except asyncio.CancelledError:
        if proc.returncode is None:
            proc.kill()
        await proc.wait()
        raise

    if return_code != 0:
        detail = "\n".join(output_tail)[-500:]
        detail = safe_video_error_message(detail)
        raise RuntimeError(
            "Video download failed. Check that the source is public and "
            "supported, and that ffmpeg is installed.\n" + detail)

    candidates = [
        path for path in dest_dir.iterdir()
        if path.is_file()
        and path.name.startswith(f"{stem}.")
        and not path.name.endswith((".part", ".ytdl", ".temp"))
    ]
    if not candidates:
        raise RuntimeError("Video downloader finished but produced no output file")
    return max(candidates, key=lambda path: path.stat().st_size)


async def process_local_file(src: Path, source_url: str, cfg: Config, db: Database,
                             uploader: Uploader,
                             progress: ProgressCb = _noop) -> int:
    """Split -> parallel upload -> auto-release server storage.

    Each part is deleted right after its own upload succeeds.
    The original is deleted only after every part is verified in Telegram.
    """
    file_id = db.create_file(src.name, source_url)
    job_dir = src.parent
    try:
        size = src.stat().st_size
        digest = hashlib.sha256()
        hashed = 0
        with src.open("rb") as fin:
            while True:
                data = fin.read(CHUNK)
                if not data:
                    break
                digest.update(data)
                hashed += len(data)
                await progress(
                    f"Hashing {src.name}\n"
                    f"{progress_bar(hashed, size)}\n"
                    f"{human_size(hashed)} / {human_size(size)}"
                )
        sha = digest.hexdigest()
        existing = db.find_by_hash(sha, exclude_id=file_id)
        if existing:
            db.update_file(file_id, status="duplicate", size=size, sha256=sha,
                           error=f"duplicate of #{existing['id']}")
            src.unlink(missing_ok=True)  # auto-release: already in Telegram
            await progress(f"Already in Telegram storage as #{existing['id']}. "
                           "Local copy released.")
            return int(existing["id"])

        db.update_file(file_id, size=size, sha256=sha, status="uploading")
        part_size = cfg.part_mib * 1024 * 1024
        total_parts = max(1, (size + part_size - 1) // part_size)
        queue: asyncio.Queue = asyncio.Queue(maxsize=cfg.upload_workers)
        uploaded = 0
        lock = asyncio.Lock()

        async def worker() -> None:
            nonlocal uploaded
            while True:
                item = await queue.get()
                try:
                    if item is None:
                        return
                    idx, part_path, part_name = item
                    part_size_bytes = part_path.stat().st_size
                    caption = (f"#{file_id} {src.name}\n"
                               f"Part {idx}/{total_parts} | {human_size(part_size_bytes)}")

                    async def part_progress(current: int, total: int,
                                            _idx: int = idx,
                                            _name: str = part_name,
                                            _psize: int = part_size_bytes) -> None:
                        denom = total or _psize
                        bar = progress_bar(current, denom)
                        sz = f"{human_size(current)} / {human_size(denom)}"
                        await progress(
                            f"Uploading part {_idx}/{total_parts}: {_name}\n"
                            f"{bar}\n{sz}")

                    await part_progress(0, part_size_bytes)
                    try:
                        result = await uploader.upload_part(
                            part_path, caption, on_progress=part_progress)
                    except TypeError:
                        result = await uploader.upload_part(part_path, caption)
                    db.mark_part_uploaded(file_id, idx, result["file_id"],
                                          result["message_id"], result["chat_id"])
                    part_path.unlink(missing_ok=True)  # auto-release this part
                    async with lock:
                        uploaded += 1
                        bar = progress_bar(uploaded, total_parts)
                        await progress(f"Uploading {src.name}\n{bar}\nPart {uploaded}/{total_parts} uploaded, local part released.")
                finally:
                    queue.task_done()

        workers = [asyncio.create_task(worker()) for _ in range(cfg.upload_workers)]
        try:
            if total_parts == 1:
                await progress(
                    f"Preparing {src.name}\n"
                    f"{progress_bar(size, size)}\n{human_size(size)}")
                db.add_part(file_id, 1, src.name, size, sha)
                await queue.put((1, src, src.name))
            else:
                with src.open("rb") as fin:
                    idx = 0
                    while True:
                        part_name = f"{src.name}.part{idx + 1:03d}"
                        part_path = job_dir / part_name
                        written = 0
                        current_part_size = min(part_size, size - idx * part_size)
                        part_hash = hashlib.sha256()
                        with part_path.open("wb") as fout:
                            while written < part_size:
                                data = fin.read(min(CHUNK, part_size - written))
                                if not data:
                                    break
                                fout.write(data)
                                part_hash.update(data)
                                written += len(data)
                                await progress(
                                    f"Preparing part {idx + 1}/{total_parts}: {src.name}\n"
                                    f"{progress_bar(written, current_part_size)}\n"
                                    f"{human_size(written)} / "
                                    f"{human_size(current_part_size)}"
                                )
                        if written == 0:
                            part_path.unlink(missing_ok=True)
                            break
                        idx += 1
                        db.add_part(file_id, idx, part_name, written,
                                    part_hash.hexdigest())
                        await queue.put((idx, part_path, part_name))
                        if written < part_size:
                            break
            for _ in workers:
                await queue.put(None)
            await asyncio.gather(*workers)
        except BaseException:
            for w in workers:
                w.cancel()
            raise

        # Manifest into Telegram storage too, then auto-release the original.
        manifest_path = job_dir / "manifest.json"
        manifest_path.write_text(json.dumps(db.manifest(file_id), indent=2),
                                 encoding="utf-8")
        try:
            await uploader.upload_part(
                manifest_path, f"#{file_id} {src.name}\nManifest (part index + hashes)")
        finally:
            manifest_path.unlink(missing_ok=True)

        src.unlink(missing_ok=True)  # auto-release original
        shutil.rmtree(job_dir, ignore_errors=True)
        db.update_file(file_id, status="completed", completed_at=int(time.time()))
        await progress(f"Done #{file_id}: {src.name} ({human_size(size)}, "
                       f"{total_parts} part(s)) in Telegram storage. "
                       "Server storage released.")
        return file_id
    except BaseException as exc:
        db.update_file(file_id, status="failed", error=str(exc)[:500])
        raise
