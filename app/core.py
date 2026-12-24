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
import os
import re
import shutil
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable, Optional, Protocol
from urllib.parse import unquote, urlparse

CHUNK = 8 * 1024 * 1024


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
    part_mib: int = 1900  # 3900 for Telegram Premium userbot
    upload_workers: int = 2  # 2-4 is the sweet spot on 2GB RAM
    aria2_connections: int = 16
    min_free_gb: float = 5.0
    # SHA-256 hash of the master admin recovery token (never the token itself)
    master_token_hash: str = ""
    admin_session_hours: float = 12.0
    virus_scan: bool = True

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
            part_mib=int(os.getenv("PART_MIB", "1900")),
            upload_workers=max(1, min(4, int(os.getenv("UPLOAD_WORKERS", "2")))),
            aria2_connections=max(1, min(32, int(os.getenv("ARIA2_CONNECTIONS", "16")))),
            min_free_gb=float(os.getenv("MIN_FREE_GB", "5")),
            master_token_hash=os.getenv("MASTER_TOKEN_HASH", "").strip().lower(),
            admin_session_hours=float(os.getenv("ADMIN_SESSION_HOURS", "12")),
            virus_scan=os.getenv("VIRUS_SCAN", "1").lower() not in ("0", "false", "no"),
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


def sanitize_filename(name: str) -> str:
    name = unquote(name or "").strip()
    name = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", name)
    name = name.strip(" .").lstrip("._") or "download.bin"
    return name[:180]


def filename_from_url(url: str) -> str:
    path = urlparse(url).path
    return sanitize_filename(Path(path).name or "download.bin")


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
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                source_url TEXT,
                size INTEGER DEFAULT 0,
                sha256 TEXT,
                status TEXT DEFAULT 'queued',
                error TEXT,
                created_at INTEGER,
                completed_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS parts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL REFERENCES files(id),
                idx INTEGER NOT NULL,
                name TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                tg_file_id TEXT,
                tg_message_id INTEGER,
                tg_chat_id INTEGER,
                status TEXT DEFAULT 'pending',
                UNIQUE(file_id, idx)
            );
            CREATE INDEX IF NOT EXISTS idx_files_sha ON files(sha256);
            CREATE INDEX IF NOT EXISTS idx_files_url ON files(source_url);
            CREATE TABLE IF NOT EXISTS users (
                telegram_id INTEGER PRIMARY KEY,
                username TEXT,
                role TEXT DEFAULT 'user',      -- owner | admin | user
                status TEXT DEFAULT 'pending', -- pending | approved | banned
                password_hash TEXT,
                totp_secret TEXT,
                failed_logins INTEGER DEFAULT 0,
                locked_until INTEGER DEFAULT 0,
                created_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS admin_sessions (
                token_hash TEXT PRIMARY KEY,
                telegram_id INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            """
        )
        self.conn.commit()

    def create_file(self, name: str, source_url: str) -> int:
        cur = self.conn.execute(
            "INSERT INTO files(name, source_url, status, created_at) VALUES(?,?,?,?)",
            (name, source_url, "downloading", int(time.time())),
        )
        self.conn.commit()
        return int(cur.lastrowid)

    def update_file(self, file_id: int, **fields) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self.conn.execute(f"UPDATE files SET {cols} WHERE id=?",
                          (*fields.values(), file_id))
        self.conn.commit()

    def add_part(self, file_id: int, idx: int, name: str, size: int, sha: str) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO parts(file_id, idx, name, size, sha256, status)"
            " VALUES(?,?,?,?,?,'pending')",
            (file_id, idx, name, size, sha),
        )
        self.conn.commit()

    def mark_part_uploaded(self, file_id: int, idx: int, tg_file_id: str,
                           tg_message_id: int, tg_chat_id: int) -> None:
        self.conn.execute(
            "UPDATE parts SET tg_file_id=?, tg_message_id=?, tg_chat_id=?,"
            " status='uploaded' WHERE file_id=? AND idx=?",
            (tg_file_id, tg_message_id, tg_chat_id, file_id, idx),
        )
        self.conn.commit()

    def get_file(self, file_id: int) -> Optional[sqlite3.Row]:
        return self.conn.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()

    def get_parts(self, file_id: int) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM parts WHERE file_id=? ORDER BY idx", (file_id,)).fetchall()

    def list_files(self, limit: int = 20) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM files WHERE status='completed' ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()

    def search_files(self, query: str, limit: int = 20) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM files WHERE status='completed' AND name LIKE ?"
            " ORDER BY id DESC LIMIT ?",
            (f"%{query}%", limit)).fetchall()

    def find_by_url(self, url: str) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM files WHERE source_url=? AND status='completed'"
            " ORDER BY id DESC LIMIT 1", (url,)).fetchone()

    def find_by_hash(self, sha: str, exclude_id: int = -1) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM files WHERE sha256=? AND status='completed' AND id<>?"
            " ORDER BY id DESC LIMIT 1", (sha, exclude_id)).fetchone()

    def stats(self) -> dict:
        row = self.conn.execute(
            "SELECT COUNT(*) AS files, COALESCE(SUM(size),0) AS bytes"
            " FROM files WHERE status='completed'").fetchone()
        parts = self.conn.execute(
            "SELECT COUNT(*) AS c FROM parts WHERE status='uploaded'").fetchone()
        return {"files": row["files"], "bytes": row["bytes"], "parts": parts["c"]}

    # ----- users / admin -----
    def ensure_owner(self, owner_id: int) -> None:
        self.conn.execute(
            "INSERT INTO users(telegram_id, role, status, created_at)"
            " VALUES(?, 'owner', 'approved', ?)"
            " ON CONFLICT(telegram_id) DO UPDATE SET role='owner', status='approved'",
            (owner_id, int(time.time())))
        self.conn.commit()

    def upsert_user(self, telegram_id: int, username: str | None) -> sqlite3.Row:
        self.conn.execute(
            "INSERT INTO users(telegram_id, username, created_at) VALUES(?,?,?)"
            " ON CONFLICT(telegram_id) DO UPDATE SET username=excluded.username",
            (telegram_id, username, int(time.time())))
        self.conn.commit()
        return self.get_user(telegram_id)

    def get_user(self, telegram_id: int) -> Optional[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM users WHERE telegram_id=?", (telegram_id,)).fetchone()

    def list_users(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT * FROM users ORDER BY role, telegram_id").fetchall()

    def set_user(self, telegram_id: int, **fields) -> None:
        cols = ", ".join(f"{k}=?" for k in fields)
        self.conn.execute(f"UPDATE users SET {cols} WHERE telegram_id=?",
                          (*fields.values(), telegram_id))
        self.conn.commit()

    def remove_user(self, telegram_id: int, owner_id: int) -> bool:
        if telegram_id == owner_id:
            return False  # owner can never be removed/banned
        cur = self.conn.execute(
            "DELETE FROM users WHERE telegram_id=? AND role<>'owner'",
            (telegram_id,))
        self.conn.execute("DELETE FROM admin_sessions WHERE telegram_id=?",
                          (telegram_id,))
        self.conn.commit()
        return cur.rowcount > 0

    def create_session(self, token_hash: str, telegram_id: int,
                       expires_at: int) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO admin_sessions(token_hash, telegram_id,"
            " expires_at) VALUES(?,?,?)", (token_hash, telegram_id, expires_at))
        self.conn.commit()

    def session_user(self, token_hash: str) -> Optional[int]:
        row = self.conn.execute(
            "SELECT telegram_id FROM admin_sessions"
            " WHERE token_hash=? AND expires_at>?", (token_hash, int(time.time()))
        ).fetchone()
        return int(row["telegram_id"]) if row else None

    def delete_sessions(self, telegram_id: int) -> None:
        self.conn.execute("DELETE FROM admin_sessions WHERE telegram_id=?",
                          (telegram_id,))
        self.conn.commit()

    def manifest(self, file_id: int) -> dict:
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
                    "telegram_file_id": p["tg_file_id"],
                    "telegram_message_id": p["tg_message_id"],
                    "telegram_chat_id": p["tg_chat_id"],
                }
                for p in self.get_parts(file_id)
            ],
        }


class Uploader(Protocol):
    async def upload_part(self, path: Path, caption: str) -> dict:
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
    except Exception:
        pass

    free = shutil.disk_usage(dest_dir).free
    needed = total + int(cfg.min_free_gb * 1024 ** 3)
    if total and free < needed:
        raise ValueError(
            f"Not enough free space: need {human_size(needed)}, free {human_size(free)}")

    dest = dest_dir / filename
    aria2 = shutil.which("aria2c")
    if aria2:
        cmd = [
            aria2, f"-x{cfg.aria2_connections}", f"-s{cfg.aria2_connections}",
            "-k1M", "--continue=true", "--auto-file-renaming=false",
            "--allow-overwrite=true", "--file-allocation=none",
            "--summary-interval=0", "-d", str(dest_dir), "-o", filename, url,
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.PIPE)
        try:
            while proc.returncode is None:
                await asyncio.sleep(3)
                if dest.exists():
                    done = dest.stat().st_size
                    pct = f" ({done * 100 // total}%)" if total else ""
                    await progress(f"Downloading {filename}: {human_size(done)}"
                                   f"{' / ' + human_size(total) if total else ''}{pct}")
                if proc.returncode is not None:
                    break
                try:
                    await asyncio.wait_for(proc.wait(), timeout=0.1)
                except asyncio.TimeoutError:
                    pass
            _, stderr = await proc.communicate()
        except asyncio.CancelledError:
            proc.kill()
            raise
        if proc.returncode != 0:
            raise RuntimeError(f"aria2 failed: {stderr.decode(errors='ignore')[-500:]}")
    else:
        import httpx
        async with httpx.AsyncClient(follow_redirects=True, timeout=None) as client:
            async with client.stream("GET", url) as resp:
                resp.raise_for_status()
                done = 0
                with dest.open("wb") as out:
                    async for data in resp.aiter_bytes(CHUNK):
                        out.write(data)
                        done += len(data)
                        if done % (64 * 1024 * 1024) < CHUNK:
                            await progress(f"Downloading {filename}: {human_size(done)}")
    if not dest.is_file() or dest.stat().st_size == 0:
        raise RuntimeError("Download produced no file")
    return dest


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
        await progress(f"Hashing {src.name} ({human_size(size)})...")
        sha = await asyncio.to_thread(sha256_file, src)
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
                    caption = (f"#{file_id} {src.name}\n"
                               f"Part {idx}/{total_parts} | {human_size(part_path.stat().st_size)}")
                    result = await uploader.upload_part(part_path, caption)
                    db.mark_part_uploaded(file_id, idx, result["file_id"],
                                          result["message_id"], result["chat_id"])
                    part_path.unlink(missing_ok=True)  # auto-release this part
                    async with lock:
                        uploaded += 1
                        await progress(f"Uploaded part {uploaded}/{total_parts} "
                                       f"to Telegram, local part released.")
                finally:
                    queue.task_done()

        workers = [asyncio.create_task(worker()) for _ in range(cfg.upload_workers)]
        try:
            with src.open("rb") as fin:
                idx = 0
                while True:
                    part_name = f"{src.name}.part{idx + 1:03d}"
                    part_path = job_dir / part_name
                    written = 0
                    part_hash = hashlib.sha256()
                    with part_path.open("wb") as fout:
                        while written < part_size:
                            data = fin.read(min(CHUNK, part_size - written))
                            if not data:
                                break
                            fout.write(data)
                            part_hash.update(data)
                            written += len(data)
                    if written == 0:
                        part_path.unlink(missing_ok=True)
                        break
                    idx += 1
                    db.add_part(file_id, idx, part_name, written, part_hash.hexdigest())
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
