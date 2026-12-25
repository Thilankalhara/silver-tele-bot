#!/usr/bin/env python3
"""Telegram Download Manager Bot with admin system.

User sends URL -> server downloads -> virus scan report first ->
split into parts (part001, part002, ...) -> parallel upload to
Telegram storage -> auto-release server storage. Export resends
parts + manifest + joiner; exe/zip/video/anything is rebuilt exact.

Admin: password + optional TOTP MFA for admins; configured owner ID has
passwordless access. Dashboard shows resources and user access controls.
"""
from __future__ import annotations

import asyncio
import html
import json
import logging
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path

from pyrogram import Client, filters
from pyrogram.types import (
    BotCommand,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

from auth import (generate_totp_secret, hash_password, hash_token, totp_uri,
                  verify_master_token, verify_password, verify_totp)
from core import (Config, Database, download_url, human_size,
                  available_video_heights, download_video_url,
                  inspect_video_url, process_local_file, VideoInspectionError,
                  safe_video_error_message, validate_url,
                  video_format_selector)
from job_queue import DownloadJob, remove_queued_jobs

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("download-manager")

cfg = Config.from_env()
cfg.work_dir.mkdir(parents=True, exist_ok=True)
Path("data").mkdir(exist_ok=True)
db = Database(cfg.db_path, cfg.database_url)
db.ensure_owner(cfg.owner_id)

app = Client(
    "download_manager",
    api_id=cfg.api_id,
    api_hash=cfg.api_hash,
    bot_token=cfg.bot_token or None,
    session_string=cfg.session_string or None,
    workdir="data",
)

BOT_COMMANDS = [
    BotCommand("start", "Start the bot"),
    BotCommand("help", "Show bot help"),
    BotCommand("id", "Show your Telegram IDs"),
    BotCommand("download", "Download a URL to Telegram storage"),
    BotCommand("stop", "Stop your jobs; admins can stop all"),
    BotCommand("list", "List stored files"),
    BotCommand("search", "Search stored files"),
    BotCommand("export", "Export file parts and joiner"),
    BotCommand("status", "Show queue and disk status"),
    BotCommand("admin", "Open the admin dashboard"),
]

job_queue: asyncio.Queue[DownloadJob] = asyncio.Queue()
current_task: asyncio.Task | None = None
current_requester_id: int | None = None
current_cancel_requested = False
states: dict[int, dict] = {}       # user_id -> {"flow": ..., ...}
sessions: dict[int, str] = {}      # user_id -> raw session token (memory only)
pending_video_choices: dict[str, dict] = {}


class TelegramUploader:
    def __init__(self, client: Client, chat_id: int):
        self.client = client
        self.chat_id = chat_id

    async def upload_part(self, path: Path, caption: str,
                          on_progress=None) -> dict:
        async def _tg_progress(current: int, total: int) -> None:
            if on_progress is not None:
                await on_progress(current, total)

        msg = await self.client.send_document(
            self.chat_id, document=str(path), caption=caption,
            force_document=True,
            progress=_tg_progress if on_progress is not None else None)
        return {"file_id": msg.document.file_id, "message_id": msg.id,
                "chat_id": self.chat_id}


# ---------- access helpers ----------
def get_or_create_user(message: Message):
    user = message.from_user
    if not user:
        return None
    row = db.upsert_user(user.id, user.username)
    if user.id == cfg.owner_id:
        db.ensure_owner(cfg.owner_id)
        row = db.get_user(user.id)
    return row


def is_approved(message: Message) -> bool:
    row = get_or_create_user(message)
    return bool(row and row["status"] == "approved")


def is_admin_user(user_id: int) -> bool:
    row = db.get_user(user_id)
    return bool(row and row["role"] in ("owner", "admin")
                and row["status"] == "approved")


def admin_logged_in(user_id: int) -> bool:
    if user_id == cfg.owner_id:
        return is_admin_user(user_id)
    token = sessions.get(user_id)
    return bool(token and db.session_user(hash_token(token)) == user_id
                and is_admin_user(user_id))


def start_session(user_id: int) -> None:
    token = secrets.token_urlsafe(32)
    sessions[user_id] = token
    db.create_session(hash_token(token), user_id,
                      int(time.time() + cfg.admin_session_hours * 3600))


def file_line(row) -> str:
    return (f"#{row['id']} {row['name']} ({human_size(row['size'] or 0)})\n"
            f"Export: /export {row['id']}")


async def delete_quietly(message: Message) -> None:
    try:
        await message.delete()
    except Exception:
        pass


# ---------- download job ----------
async def run_job(url: str, status_msg: Message,
                  format_selector: str | None = None,
                  output_name: str | None = None) -> None:
    last_edit = 0.0
    stored = False

    async def progress(text: str) -> None:
        nonlocal last_edit
        now = time.monotonic()
        if now - last_edit < 4:
            return
        last_edit = now
        try:
            await status_msg.edit_text(text)
        except Exception as exc:
            log.warning("Could not update download progress message: %s", exc)

    existing = db.find_by_url(url)
    if existing:
        keyboard = InlineKeyboardMarkup([[
            InlineKeyboardButton(
                "Export parts",
                callback_data=f"export:{existing['id']}",
            )
        ]])
        await status_msg.edit_text(
            f"Already in Telegram storage:\n{file_line(existing)}",
            reply_markup=keyboard)
        return

    job_dir = Path(tempfile.mkdtemp(prefix="job_", dir=cfg.work_dir))
    try:
        if format_selector and output_name:
            src = await download_video_url(
                url, job_dir, format_selector, output_name, progress)
        else:
            src = await download_url(url, job_dir, cfg, progress)

        uploader = TelegramUploader(app, cfg.storage_chat_id)
        file_id = await process_local_file(src, url, cfg, db, uploader, progress)
        stored = True
        row = db.get_file(file_id)
        part_count = len(db.get_parts(file_id))
        joiner_note = ""
        if part_count > 1:
            await status_msg.edit_text(
                "All parts are stored in Telegram. Sending the joiner tools...")
            try:
                await send_joiner_files(status_msg.chat.id)
            except Exception:
                log.exception("Could not send joiner tools after multipart upload")
                joiner_note = (
                    "\nCould not send the joiner tools automatically. "
                    "Use /export to retry.")
            else:
                joiner_note = (
                    "\nJoiner tools are attached below. Export all parts and "
                    "manifest.json, put everything in one folder, and run "
                    "join_setup.bat on Windows.")
            export_note = "Tap Export parts to receive all parts and the manifest."
        else:
            export_note = (
                "Tap Export parts to receive the file. No joiner is needed.")
        keyboard = InlineKeyboardMarkup([[
            InlineKeyboardButton("Export parts", callback_data=f"export:{file_id}")
        ]])
        await status_msg.edit_text(
            f"Stored in Telegram as parts, server storage released.\n"
            f"{file_line(row)}\n{export_note}{joiner_note}",
            reply_markup=keyboard)
    except asyncio.CancelledError:
        shutil.rmtree(job_dir, ignore_errors=True)
        if stored:
            await status_msg.edit_text(
                "File is already stored in Telegram. Cancelled the remaining "
                "joiner delivery; use Export parts to retrieve it.")
        else:
            await status_msg.edit_text("Cancelled. Temporary files released.")
        raise
    except Exception as exc:
        log.exception("job failed")
        await status_msg.edit_text(
            f"Failed: {exc}\nTemp folder kept for check: {job_dir}")


async def queue_worker() -> None:
    global current_task, current_requester_id, current_cancel_requested
    while True:
        job = await job_queue.get()
        current_requester_id = job.requester_id
        current_cancel_requested = False
        try:
            current_task = asyncio.create_task(
                run_job(job.url, job.status_message,
                        job.format_selector, job.output_name))
            await current_task
        except asyncio.CancelledError:
            pass
        except Exception:
            log.exception("queue worker error")
        finally:
            current_task = None
            current_requester_id = None
            current_cancel_requested = False
            job_queue.task_done()


# ---------- user commands ----------
@app.on_message(filters.command(["start", "help"]))
async def cmd_help(_, message: Message) -> None:
    log.info("Received /start or /help from user %s", message.from_user.id if message.from_user else None)
    row = get_or_create_user(message)
    if row and row["status"] == "banned":
        await message.reply_text("You are banned from this bot.")
        return
    if not row or row["status"] != "approved":
        keyboard = InlineKeyboardMarkup([[
            InlineKeyboardButton("Request access", callback_data="access:request")
        ]])
        await message.reply_text(
            "This is a private download bot. Request access and an admin "
            "will approve you.", reply_markup=keyboard)
        return
    await message.reply_text(
        "Download Manager Bot\n\n"
        "Send a supported video link or a direct HTTP/HTTPS file link, or:\n"
        "/download <link> - download, virus scan, split parts, push to Telegram\n"
        "/stop - cancel your active and queued downloads; admins can use /stop all\n"
        "/list - stored files\n"
        "/search <name> - search storage\n"
        "/export <id> - parts (part001, part002...) + manifest + joiner\n"
        "/status - queue + disk\n"
        "/admin - admin login/dashboard (admins only)\n\n"
        "Exe, zip, video, anything: export all parts into one folder, "
        "run the joiner, original file is rebuilt exact.\n"
        "Supported public video links show quality options; site support varies.")


@app.on_callback_query(filters.regex(r"^access:request$"))
async def cb_access_request(_, query) -> None:
    user = query.from_user
    db.upsert_user(user.id, user.username)
    await query.answer("Access requested.")
    keyboard = InlineKeyboardMarkup([[
        InlineKeyboardButton("Approve", callback_data=f"approve:{user.id}"),
        InlineKeyboardButton("Ban", callback_data=f"ban:{user.id}"),
    ]])
    await app.send_message(
        cfg.owner_id,
        f"Access request: {user.first_name} (@{user.username or '-'}) "
        f"id {user.id}", reply_markup=keyboard)


@app.on_message(filters.command("id"))
async def cmd_id(_, message: Message) -> None:
    log.info("Received /id from user %s", message.from_user.id if message.from_user else None)
    await message.reply_text(
        f"Your user ID: {message.from_user.id if message.from_user else '?'}\n"
        f"This chat ID: {message.chat.id}")


async def enqueue(url: str, message: Message) -> None:
    requester = message.from_user
    if not requester or not is_approved(message):
        await message.reply_text("No access yet. Send /start and request access.")
        return
    try:
        url = validate_url(url)
    except ValueError as exc:
        await message.reply_text(f"❌ Invalid link: {exc}")
        return
    status = await message.reply_text(
        "Checking the link for available video qualities...")
    try:
        info = await inspect_video_url(url)
    except VideoInspectionError as exc:
        detail = safe_video_error_message(str(exc))
        await status.edit_text(
            f"Could not inspect this video link: {detail}", parse_mode=None)
        return
    if info:
        heights = available_video_heights(info)
        token = secrets.token_urlsafe(7)
        now = time.monotonic()
        for key in [key for key, choice in pending_video_choices.items()
                    if now - choice["created_at"] > 600]:
            pending_video_choices.pop(key, None)
        if len(pending_video_choices) >= 256:
            oldest = min(pending_video_choices,
                         key=lambda key: pending_video_choices[key]["created_at"])
            pending_video_choices.pop(oldest, None)
        pending_video_choices[token] = {
            "url": url,
            "requester_id": requester.id,
            "output_name": str(info.get("title") or info.get("id") or "video"),
            "heights": heights,
            "created_at": now,
        }
        buttons = [
            InlineKeyboardButton(
                f"{height}p",
                callback_data=f"videoq:{token}:{height}")
            for height in heights
        ]
        buttons.append(InlineKeyboardButton(
            "Best", callback_data=f"videoq:{token}:best"))
        keyboard = InlineKeyboardMarkup(
            [buttons[index:index + 2] for index in range(0, len(buttons), 2)]
            + [[InlineKeyboardButton(
                "Cancel", callback_data=f"videoq:{token}:cancel")]])
        title = str(info.get("title") or "Video")[:200]
        await status.edit_text(
            f"Video: {title}\nChoose an available quality:",
            reply_markup=keyboard, parse_mode=None)
        return

    await status.edit_text(
        f"Queued (position {job_queue.qsize() + 1}): {url}")
    await job_queue.put(DownloadJob(url, status, requester.id))


@app.on_callback_query(filters.regex(
        r"^videoq:([A-Za-z0-9_-]+):(best|[0-9]{1,4}|cancel)$"))
async def cb_video_quality(_, query) -> None:
    match = re.fullmatch(
        r"videoq:([A-Za-z0-9_-]+):(best|[0-9]{1,4}|cancel)",
        query.data or "")
    if not match or not query.message or not query.from_user:
        await query.answer("This quality selection is no longer available.",
                           show_alert=True)
        return
    token, choice = match.groups()
    pending = pending_video_choices.get(token)
    if not pending or pending["requester_id"] != query.from_user.id:
        await query.answer("This quality selection expired or belongs to someone else.",
                           show_alert=True)
        return
    if time.monotonic() - pending["created_at"] > 600:
        pending_video_choices.pop(token, None)
        await query.answer("This quality selection has expired.",
                           show_alert=True)
        return
    user_row = db.get_user(query.from_user.id)
    if not user_row or user_row["status"] != "approved":
        pending_video_choices.pop(token, None)
        await query.answer("Access is no longer approved.", show_alert=True)
        return
    if choice == "cancel":
        pending_video_choices.pop(token, None)
        await query.message.edit_text("Video download cancelled.")
        await query.answer()
        return
    if choice != "best" and int(choice) not in pending["heights"]:
        await query.answer("That quality is not available.", show_alert=True)
        return

    pending_video_choices.pop(token, None)
    selector = video_format_selector(
        None if choice == "best" else int(choice))
    status = query.message
    await status.edit_text(
        f"Queued (position {job_queue.qsize() + 1}): "
        f"{pending['output_name']} "
        f"({choice if choice == 'best' else choice + 'p'})",
        parse_mode=None)
    await job_queue.put(DownloadJob(
        pending["url"], status, query.from_user.id, selector,
        pending["output_name"]))
    await query.answer("Quality selected; download queued.")


@app.on_message(filters.command("download"))
async def cmd_download(_, message: Message) -> None:
    parts = message.text.split(maxsplit=1)
    if len(parts) < 2:
        await message.reply_text("Usage: /download <link>")
        return
    await enqueue(parts[1].strip(), message)


@app.on_message(filters.command("stop"))
async def cmd_stop(_, message: Message) -> None:
    global current_cancel_requested
    requester = message.from_user
    if not requester:
        return

    args = (message.text or "").split()[1:]
    if len(args) > 1 or (args and args[0].lower() != "all"):
        await message.reply_text("Usage: /stop [all] (admins only for /stop all)")
        return
    stop_all = bool(args)
    if stop_all and not admin_logged_in(requester.id):
        await message.reply_text("Admin login required. Use /admin first.")
        return

    queued_jobs = remove_queued_jobs(
        job_queue, None if stop_all else requester.id)
    active_job = current_task is not None and (
        stop_all or current_requester_id == requester.id)
    if active_job and not current_cancel_requested:
        current_cancel_requested = True
        current_task.cancel()

    for job in queued_jobs:
        try:
            reason = ("Cancelled by admin before it started."
                      if stop_all else "Cancelled by you before it started.")
            await job.status_message.edit_text(reason)
        except Exception as exc:
            log.warning("Could not update cancelled job message: %s", exc)

    if not active_job and not queued_jobs:
        await message.reply_text("You have no active or queued downloads.")
        return
    actions = []
    if active_job:
        actions.append("stopping the active job" if stop_all
                       else "stopping your active job")
    if queued_jobs:
        actions.append(f"cancelled {len(queued_jobs)} queued job(s)")
    await message.reply_text(
        ("Admin stop: " if stop_all else "Done: ")
        + " and ".join(actions) + ".")


@app.on_message(filters.command("list"))
async def cmd_list(_, message: Message) -> None:
    if not is_approved(message):
        return
    rows = db.list_files(20)
    await message.reply_text(
        "\n\n".join(file_line(r) for r in rows) if rows else "Storage is empty.")


@app.on_message(filters.command("search"))
async def cmd_search(_, message: Message) -> None:
    if not is_approved(message):
        return
    parts = message.text.split(maxsplit=1)
    if len(parts) < 2:
        await message.reply_text("Usage: /search <name>")
        return
    rows = db.search_files(parts[1].strip())
    await message.reply_text(
        "\n\n".join(file_line(r) for r in rows) if rows else "Not found.")


async def do_export(chat_id: int, file_id: int) -> None:
    row = db.get_file(file_id)
    if not row or row["status"] != "completed":
        await app.send_message(chat_id, f"No completed file #{file_id}.")
        return
    parts = db.get_parts(file_id)
    multipart = len(parts) > 1
    if multipart:
        try:
            await send_joiner_files(chat_id)
        except Exception as exc:
            log.exception("Could not send joiner files during export")
            await app.send_message(chat_id, f"Joiner files could not be sent: {exc}")
    await app.send_message(
        chat_id,
        f"Export #{file_id}: {row['name']} ({human_size(row['size'])}, "
        f"{len(parts)} part(s): part001...part{len(parts):03d}).\n"
        + ("Download all parts, manifest, and joiner into ONE folder, then run "
           "join_setup.bat (Windows) or join_setup.py to rebuild and verify "
           "the original file."
           if multipart else
           "This file is one part; download the attachment directly. "
           "No joiner is needed."))
    for part in parts:
        try:
            await app.copy_message(chat_id, part["tg_chat_id"],
                                   part["tg_message_id"])
        except Exception:
            await app.send_document(chat_id, part["tg_file_id"],
                                    caption=part["name"])
    if multipart:
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = Path(tmp) / "manifest.json"
            manifest_path.write_text(
                json.dumps(db.manifest(file_id, include_telegram_metadata=False),
                           indent=2),
                encoding="utf-8")
            await app.send_document(chat_id, str(manifest_path),
                                    caption="manifest.json (part index + hashes)")


async def send_joiner_files(chat_id: int) -> None:
    for name in ("join_setup.py", "join_setup.bat", "part_manager.py"):
        path = Path(__file__).parent / name
        if not path.is_file():
            raise FileNotFoundError(f"Required joiner file is missing: {path}")
        await app.send_document(chat_id, str(path), caption=name)


@app.on_message(filters.command("export"))
async def cmd_export(_, message: Message) -> None:
    if not is_approved(message):
        return
    parts = message.text.split()
    if len(parts) < 2 or not parts[1].isdigit():
        await message.reply_text(
            "Use /export <id> (for example, /export 3). See /list for file IDs, "
            "or tap Export parts on the stored-file message.")
        return
    await do_export(message.chat.id, int(parts[1]))


@app.on_callback_query(filters.regex(r"^export:(\d+)$"))
async def cb_export(_, query) -> None:
    row = db.get_user(query.from_user.id)
    if not row or row["status"] != "approved":
        await query.answer("No access.", show_alert=True)
        return
    await query.answer("Exporting parts...")
    await do_export(query.message.chat.id, int(query.data.split(":")[1]))


@app.on_message(filters.command("status"))
async def cmd_status(_, message: Message) -> None:
    if not is_approved(message):
        return
    usage = shutil.disk_usage(cfg.work_dir)
    await message.reply_text(
        f"Current job: {'running' if current_task else 'idle'}\n"
        f"Queued: {job_queue.qsize()}\n"
        f"Server disk free: {human_size(usage.free)} / {human_size(usage.total)}")


# ---------- admin ----------
def dashboard_text(user_id: int) -> str:
    usage = shutil.disk_usage(cfg.work_dir)
    s = db.stats()
    users = db.list_users()
    owner = user_id == cfg.owner_id
    lines = [
        "<b>🛠 ADMIN CONTROL CENTER</b>",
        "<i>Bot overview and user access</i>",
        "",
        "<b>📊 SYSTEM</b>",
        f"📦 <b>Stored files:</b> {s['files']} "
        f"({s['parts']} parts · {human_size(s['bytes'])})",
        f"👥 <b>Users:</b> {len(users)} · Approved: "
        f"{sum(1 for u in users if u['status'] == 'approved')} | "
        f"Pending: {sum(1 for u in users if u['status'] == 'pending')} · "
        f"Banned: {sum(1 for u in users if u['status'] == 'banned')}",
        f"⚙️ <b>Queue:</b> {job_queue.qsize()} · "
        f"Active job: {'running' if current_task else 'idle'}",
        f"💽 <b>Disk free:</b> {human_size(usage.free)} / "
        f"{human_size(usage.total)}",
    ]
    try:
        import psutil
        vm = psutil.virtual_memory()
        lines.append(
            f"🖥 <b>CPU:</b> {psutil.cpu_percent(interval=0.5):.0f}% · "
            f"<b>RAM:</b> {human_size(vm.used)} / {human_size(vm.total)} "
            f"({vm.percent:.0f}%)")
        net = psutil.net_io_counters()
        lines.append(
            f"🌐 <b>Network:</b> ↓ {human_size(net.bytes_recv)} · "
            f"↑ {human_size(net.bytes_sent)}")
    except Exception:
        lines.append("🖥 <i>Install psutil for CPU/RAM statistics.</i>")
    lines.extend([
        "",
        "<b>👤 USER ACCESS</b>",
        "<code>/admin users</code> — show saved users",
        "<code>/admin approve @alice123</code> — approve a request",
        "<code>/admin ban 123456789</code> — block a user",
        "<code>/admin unban @alice123</code> — restore access",
        "<code>/admin remove @alice123</code> — delete the user; they must "
        "request approval again",
        "",
        "<b>💡 Target tips</b>",
        "Use a numeric Telegram ID or a unique @username already known to "
        "the bot.",
        "<code>/admin remove 123456789</code>",
    ])
    if owner:
        lines.extend([
            "",
            "<b>👑 OWNER ONLY</b>",
            "<code>/admin promote @alice123</code> — make a user an admin",
            "<code>/admin demote @alice123</code> — return an admin to user",
            "Only the owner can promote, demote, or remove admin accounts.",
            "<i>Owner access uses your configured Telegram account without a "
            "password. Protect that account.</i>",
        ])
    else:
        lines.extend([
            "",
            "<b>🔐 ADMIN SECURITY</b>",
            "<code>/admin changepassword</code> · "
            "<code>/admin mfa</code> · <code>/admin logout</code>",
        ])
    lines.extend([
        "",
        "<b>🧰 BOT</b>",
        "<code>/stop all</code> — stop active and queued jobs",
    ])
    return "\n".join(lines)


def admin_dashboard_keyboard(user_id: int) -> InlineKeyboardMarkup:
    buttons = [[
        InlineKeyboardButton("👥 Users", callback_data="adminpanel:users"),
        InlineKeyboardButton("🔄 Refresh", callback_data="adminpanel:dashboard"),
    ]]
    if user_id != cfg.owner_id:
        buttons.append([InlineKeyboardButton(
            "🔒 Log out", callback_data="adminpanel:logout")])
    return InlineKeyboardMarkup(buttons)


def admin_users_text() -> str:
    users = db.list_users()
    lines = ["<b>👥 BOT USERS</b>"]
    for user_row in users[:25]:
        username = ("@" + html.escape(user_row["username"])
                    if user_row["username"] else "no username")
        lines.append(
            f"<code>{user_row['telegram_id']}</code> {username} · "
            f"{html.escape(user_row['role'])}/{html.escape(user_row['status'])}")
    if len(users) > 25:
        lines.append(f"<i>Showing 25 of {len(users)} users.</i>")
    if not users:
        lines.append("No users yet.")
    lines.append("\nUse <code>/admin remove @username</code> or "
                 "<code>/admin remove 123456789</code> to remove a user.")
    return "\n".join(lines)


@app.on_message(filters.command("admin"))
async def cmd_admin(_, message: Message) -> None:
    user = message.from_user
    row = get_or_create_user(message)
    if not row or row["role"] not in ("owner", "admin"):
        await message.reply_text("Admins only.")
        return
    args = message.text.split()[1:]
    action = args[0].lower() if args else ""

    if user.id == cfg.owner_id:
        states.pop(user.id, None)

    if action == "logout":
        if user.id == cfg.owner_id:
            await message.reply_text(
                "Owner access is passwordless and tied to your configured "
                "Telegram account. Secure that account.")
            return
        sessions.pop(user.id, None)
        db.delete_sessions(user.id)
        states.pop(user.id, None)
        await message.reply_text("Admin logged out.")
        return

    if not admin_logged_in(user.id):
        if not row["password_hash"]:
            states[user.id] = {"flow": "setup_password"}
            await message.reply_text(
                "First admin login: send a new admin password "
                "(min 8 characters). Your message will be deleted.")
        else:
            states[user.id] = {"flow": "login_password"}
            await message.reply_text(
                "Admin login: send your admin password. "
                "Your message will be deleted.")
        return

    # Logged-in admin actions
    if action in ("", "dashboard"):
        await message.reply_text(
            dashboard_text(user.id),
            reply_markup=admin_dashboard_keyboard(user.id))
    elif action == "users":
        await message.reply_text(
            admin_users_text(),
            reply_markup=admin_dashboard_keyboard(user.id))
    elif action in ("approve", "ban", "unban", "remove", "promote", "demote"):
        if len(args) != 2:
            await message.reply_text(
                f"Usage: /admin {action} <user_id|@username>")
            return
        if action in ("promote", "demote") and user.id != cfg.owner_id:
            await message.reply_text("Only the owner can promote/demote admins.")
            return
        target_id = db.resolve_user_identifier(args[1])
        if target_id is None:
            await message.reply_text(
                "User not found or username is ambiguous. Use a positive "
                "Telegram user ID, or a unique @username already known to "
                "the bot.")
            return
        target = db.get_user(target_id)
        if target_id == cfg.owner_id:
            await message.reply_text("Owner can never be banned, removed, or demoted.")
            return
        if target and target["role"] == "admin" and user.id != cfg.owner_id \
                and action in ("ban", "remove"):
            await message.reply_text("Only the owner can ban/remove another admin.")
            return
        if not target:
            db.upsert_user(target_id, None)
            target = db.get_user(target_id)
        if action == "approve":
            db.set_user(target_id, status="approved")
            await message.reply_text(f"Approved user {target_id}.")
            try:
                await app.send_message(target_id, "Access approved. Send /start.")
            except Exception:
                pass
        elif action == "ban":
            db.set_user(target_id, status="banned")
            db.delete_sessions(target_id)
            sessions.pop(target_id, None)
            await message.reply_text(f"Banned user {target_id}.")
        elif action == "unban":
            db.set_user(target_id, status="approved")
            await message.reply_text(f"Unbanned user {target_id}.")
        elif action == "remove":
            ok = db.remove_user(target_id, cfg.owner_id)
            sessions.pop(target_id, None)
            await message.reply_text(
                f"Removed user {target_id}." if ok else "Could not remove user.")
        elif action == "promote":
            db.set_user(target_id, role="admin", status="approved")
            await message.reply_text(
                f"Promoted {target_id} to admin. They set a password with /admin.")
        elif action == "demote":
            db.set_user(target_id, role="user")
            db.delete_sessions(target_id)
            sessions.pop(target_id, None)
            await message.reply_text(f"Demoted {target_id} to normal user.")
    elif action == "changepassword":
        if user.id == cfg.owner_id:
            await message.reply_text(
                "The configured owner uses passwordless access through "
                "their Telegram account.")
            return
        states[user.id] = {"flow": "change_old"}
        await message.reply_text("Send your OLD admin password.")
    elif action == "mfa":
        if user.id == cfg.owner_id:
            await message.reply_text(
                "The configured owner uses passwordless access through "
                "their Telegram account.")
            return
        secret = generate_totp_secret()
        states[user.id] = {"flow": "mfa_setup", "secret": secret}
        await message.reply_text(
            "Add this secret to Google/Microsoft Authenticator, then send "
            f"the current 6-digit code to confirm:\n\nSecret: {secret}\n"
            f"URI: {totp_uri(secret, str(user.id))}\n\n"
            "Codes change every 30 seconds. Keep the secret private.")
    else:
        await message.reply_text(
            dashboard_text(user.id),
            reply_markup=admin_dashboard_keyboard(user.id))


@app.on_callback_query(filters.regex(
        r"^adminpanel:(dashboard|users|logout)$"))
async def cb_admin_panel(_, query) -> None:
    user = query.from_user
    if not admin_logged_in(user.id):
        await query.answer("Admin login required: /admin", show_alert=True)
        return
    if not query.message:
        await query.answer("Admin panel message is unavailable.",
                           show_alert=True)
        return
    action = query.data.split(":", 1)[1]
    if action == "logout":
        if user.id == cfg.owner_id:
            await query.answer("Owner access is tied to your Telegram account.",
                               show_alert=True)
            return
        sessions.pop(user.id, None)
        db.delete_sessions(user.id)
        states.pop(user.id, None)
        await query.message.edit_text(
            "Logged out. Use /admin to sign in.", reply_markup=None)
        await query.answer("Logged out.")
    elif action == "users":
        await query.message.edit_text(
            admin_users_text(),
            reply_markup=InlineKeyboardMarkup([[
                InlineKeyboardButton(
                    "⬅️ Dashboard", callback_data="adminpanel:dashboard")
            ]]))
        await query.answer()
    else:
        await query.message.edit_text(
            dashboard_text(user.id),
            reply_markup=admin_dashboard_keyboard(user.id))
        await query.answer()


@app.on_callback_query(filters.regex(r"^(approve|ban):(\d+)$"))
async def cb_approve_ban(_, query) -> None:
    if not admin_logged_in(query.from_user.id) \
            and query.from_user.id != cfg.owner_id:
        await query.answer("Admin login required: /admin", show_alert=True)
        return
    action, target = query.data.split(":")
    target_id = int(target)
    if target_id == cfg.owner_id:
        await query.answer("Owner is protected.", show_alert=True)
        return
    db.upsert_user(target_id, None)
    db.set_user(target_id, status="approved" if action == "approve" else "banned")
    await query.answer(f"{action} done for {target_id}")


# ---------- sensitive text flows + plain links ----------
@app.on_message(filters.text & ~filters.command(
    ["start", "help", "id", "download", "list", "search", "export",
     "status", "admin"]))
async def text_handler(_, message: Message) -> None:
    user = message.from_user
    if not user:
        return
    text = (message.text or "").strip()
    state = states.get(user.id)

    if state:
        flow = state["flow"]
        row = db.get_user(user.id)
        await delete_quietly(message)  # passwords/codes/tokens

        if flow == "setup_password":
            if len(text) < 8:
                await app.send_message(message.chat.id,
                                       "Password too short. Min 8 characters. Try /admin again.")
                states.pop(user.id, None)
                return
            db.set_user(user.id, password_hash=hash_password(text),
                        failed_logins=0, locked_until=0)
            states.pop(user.id, None)
            start_session(user.id)
            await app.send_message(message.chat.id,
                                   "Admin password set. Logged in.\n\n"
                                   + dashboard_text(user.id),
                                   reply_markup=admin_dashboard_keyboard(user.id))
            return

        if flow == "login_password":
            if row and row["locked_until"] and row["locked_until"] > time.time():
                states[user.id] = {"flow": "master_token"}
                await app.send_message(
                    message.chat.id,
                    "Too many wrong passwords. Account locked. "
                    "Owner can send the master admin token to recover access.")
                return
            if row and verify_password(text, row["password_hash"]):
                db.set_user(user.id, failed_logins=0, locked_until=0)
                if row["totp_secret"]:
                    states[user.id] = {"flow": "login_totp"}
                    await app.send_message(
                        message.chat.id,
                        "Password correct. Send the 6-digit authenticator code.")
                else:
                    states.pop(user.id, None)
                    start_session(user.id)
                    await app.send_message(message.chat.id,
                                           "Admin logged in.\n\n"
                                           + dashboard_text(user.id),
                                           reply_markup=admin_dashboard_keyboard(
                                               user.id))
            else:
                failed = (row["failed_logins"] or 0) + 1 if row else 1
                locked = int(time.time()) + 900 if failed >= 5 else 0
                if row:
                    db.set_user(user.id, failed_logins=failed, locked_until=locked)
                states[user.id] = {"flow": "master_token"}
                await app.send_message(
                    message.chat.id,
                    "Password mismatch. If you are the main owner, send the "
                    "master admin token to recover access. Normal admins: "
                    "ask the owner to reset you. Send /admin to try password again "
                    "after lock time.")
            return

        if flow == "master_token":
            states.pop(user.id, None)
            if user.id == cfg.owner_id and verify_master_token(
                    text, cfg.master_token_hash):
                db.set_user(user.id, failed_logins=0, locked_until=0)
                start_session(user.id)
                await app.send_message(
                    message.chat.id,
                    "Master token accepted. Owner access granted. "
                    "Change your admin password now with /admin changepassword.\n\n"
                    + dashboard_text(user.id),
                    reply_markup=admin_dashboard_keyboard(user.id))
            else:
                await app.send_message(message.chat.id,
                                       "Master token rejected. Access denied.")
            return

        if flow == "login_totp":
            states.pop(user.id, None)
            if row and verify_totp(row["totp_secret"], text):
                start_session(user.id)
                await app.send_message(message.chat.id,
                                       "MFA verified. Admin logged in.\n\n"
                                       + dashboard_text(user.id),
                                       reply_markup=admin_dashboard_keyboard(
                                           user.id))
            else:
                await app.send_message(message.chat.id,
                                       "Wrong authenticator code. Send /admin to retry.")
            return

        if flow == "mfa_setup":
            secret = state.get("secret", "")
            states.pop(user.id, None)
            if verify_totp(secret, text):
                db.set_user(user.id, totp_secret=secret)
                await app.send_message(
                    message.chat.id,
                    "MFA enabled. Future admin logins need password + "
                    "6-digit code (changes every 30 seconds).")
            else:
                await app.send_message(message.chat.id,
                                       "Code did not match. MFA not enabled. Try /admin mfa again.")
            return

        if flow == "change_old":
            if row and verify_password(text, row["password_hash"]):
                states[user.id] = {"flow": "change_new"}
                await app.send_message(message.chat.id,
                                       "Old password correct. Send NEW password (min 8).")
            else:
                states.pop(user.id, None)
                await app.send_message(message.chat.id,
                                       "Old password mismatch. Password not changed.")
            return

        if flow == "change_new":
            states.pop(user.id, None)
            if len(text) < 8:
                await app.send_message(message.chat.id,
                                       "New password too short. Not changed.")
                return
            db.set_user(user.id, password_hash=hash_password(text))
            await app.send_message(message.chat.id, "Admin password changed.")
            return

    words = text.strip().split()
    if words and "://" in words[0]:
        await enqueue(words[0].rstrip(".,!?"), message)


async def main() -> None:
    await app.start()
    worker = asyncio.create_task(queue_worker())
    try:
        me = await app.get_me()
        if cfg.bot_token:
            await app.set_bot_commands(BOT_COMMANDS)
            log.info("Telegram slash-command menu configured")
        else:
            log.info("Skipping slash-command menu setup for user-session mode")
        log.info("Bot started as @%s, storage chat %s", me.username, cfg.storage_chat_id)
        await asyncio.Event().wait()
    finally:
        worker.cancel()
        await app.stop()


if __name__ == "__main__":
    asyncio.run(main())
