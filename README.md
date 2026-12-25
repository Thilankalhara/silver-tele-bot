# Telegram Download Manager Bot

Download files from supported public video pages or direct HTTP/HTTPS links, choose an available video quality, scan the download, split large files into Telegram-sized parts, and store them in a private Telegram channel. Site support varies, and private/login-required media is not accessed. Users can export the parts and rebuild the original file with SHA-256 verification.

> **Important:** This project is intended for links and files you have permission to download and share. A virus scan is not a guarantee that a file is safe. Review the report and only run files from sources you trust.

## What it does

1. An approved user sends `/download <url>` (or sends a supported video URL or direct HTTP/HTTPS file URL).
2. The bot downloads the file to its server and scans it before upload.
3. The file is divided into parts (1,900 MiB by default) and uploaded to a private Telegram storage channel.
4. After the parts and manifest are uploaded, the bot removes the local job files.
5. A user exports the parts and runs the included joiner to reconstruct and verify the original file.

Other features include an approval-based access list, admin dashboard, optional authenticator MFA, duplicate detection, and a SQLite index.

## Repository layout

```text
app/       Bot runtime, scanning, auth, splitting, and join helper
deploy/    Colab deployment notebooks
scripts/   Maintenance and pre-push checks
tests/     Automated tests
```

Docker and project configuration files, this README, and the license remain at the repository root.

## Requirements

- Python 3.10+ and pip, or Docker with Docker Compose
- Telegram API ID and API hash from [my.telegram.org](https://my.telegram.org)
- A Telegram bot token from [@BotFather](https://t.me/BotFather)
- A private Telegram channel where the bot is an administrator with permission to post
- A server with sufficient **disk space**: allow space for the original download, in-progress parts, and a safety reserve. The default reserve is 5 GiB. Large jobs can require substantially more than 5 GiB free.
- ClamAV for antivirus scanning. The provided Docker image installs it; other installation methods may report scans as unknown if ClamAV is unavailable.

## Quick start with Docker

Clone the repository and enter its folder:

```bash
git clone https://github.com/Thilankalhara/silver-tele-bot.git
cd silver-tele-bot
```

Create your private environment file from the template:

```bash
cp .env.example .env
```

On Windows PowerShell, use:

```powershell
Copy-Item .env.example .env
```

Edit `.env` and fill in `API_ID`, `API_HASH`, `BOT_TOKEN`, `OWNER_ID`, and `STORAGE_CHAT_ID`. Do not paste real credentials into source code, documentation, or notebook cells.

Get your numeric user ID from a Telegram ID utility you trust. For a private channel, its numeric chat ID is typically `-100` followed by the channel ID shown in a private message link (`https://t.me/c/<channel_id>/<message_id>`). Verify the ID before starting the bot.

Start and inspect the service:

```bash
docker compose up -d --build
docker compose logs -f
```

The Compose file mounts `data/` and `work/` on the host. Back up `data/` to preserve the SQLite catalog and admin state. Keep `.env`, Telegram tokens, API credentials, and session strings private; never commit them.

## Run without Docker

Install the requirements, [aria2](https://aria2.github.io/) for segmented direct downloads, and FFmpeg for joining separately downloaded video/audio streams. Install ClamAV if you want antivirus scanning on this setup.

```bash
python -m venv .venv
```

Activate the environment:

```powershell
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
```

```bash
# Linux/macOS
source .venv/bin/activate
```

Then install dependencies, create and edit `.env` as described above, and run:

```bash
python -m pip install -r requirements.txt
python app/bot.py
```

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `API_ID`, `API_HASH` | Yes | — | Telegram application credentials |
| `BOT_TOKEN` | One of these | — | Bot token from BotFather |
| `SESSION_STRING` | One of these | — | Optional Pyrogram user session; treat as a password |
| `OWNER_ID` | Yes | — | Numeric Telegram user ID for the owner |
| `STORAGE_CHAT_ID` | Yes | — | Private channel ID where uploaded parts are stored |
| `PART_MIB` | No | `1900` | Part size in MiB; use `3900` only with an eligible Premium user session |
| `UPLOAD_WORKERS` | No | `2` | Parallel upload workers (clamped to 1–4) |
| `ARIA2_CONNECTIONS` | No | `16` | Per-download aria2 connections (clamped to 1–32) |
| `MIN_FREE_GB` | No | `5` | Free-space reserve required in addition to the reported download size |
| `WORK_DIR` | No | `work` | Temporary download and job directory |
| `DB_PATH` | No | `data/index.db` | SQLite catalog path |
| `DATABASE_URL` | No | — | PostgreSQL connection URL; when set, PostgreSQL replaces SQLite |
| `VIRUS_SCAN` | No | `1` | Set to `0`, `false`, or `no` to disable scanning (not recommended) |
| `MASTER_TOKEN_HASH` | No | — | Legacy owner recovery-token hash; passwordless owner access does not use it |
| `ADMIN_SESSION_HOURS` | No | `12` | Admin login session lifetime |

Review `.env.example` for the complete template. The Docker Compose configuration has a 1 GiB memory limit by default; adjust it to match your server and workload. More upload workers can increase network and disk usage.

## Telegram commands

| Command | Description |
| --- | --- |
| `/start` | Show help or request access |
| `/id` | Show the sender's Telegram user ID and current chat ID |
| `/download <url>` | Select quality for supported video links or queue a direct HTTP/HTTPS download |
| `/stop` | Cancel your own active and queued downloads; `/stop all` is admin-only |
| `/list` | List completed files |
| `/search <name>` | Search the completed-file catalog |
| `/export <id>` | Send the stored parts, manifest, and joiner |
| `/status` | Show queue and disk status |
| `/admin` | Admin login and dashboard |

Bot-token sessions register this command list with Telegram at startup. User-session mode cannot configure the slash-command menu. Admins can use `/stop all` after logging in to cancel the active job and every queued job.

New users must request access and be approved. The admin dashboard has **Users** and **Refresh** buttons and shows ready-to-copy examples. Admin user-management commands accept a numeric Telegram user ID or a unique `@username` already known to the bot: `/admin approve <id|@username>`, `/admin ban <id|@username>`, `/admin unban <id|@username>`, `/admin remove <id|@username>`, `/admin promote <id|@username>`, and `/admin demote <id|@username>`. For example, `/admin remove @alice123` or `/admin ban 123456789`. Usernames are resolved from the bot's stored user list; use a numeric ID if the username is unknown or ambiguous. Only the owner can promote, demote, or remove admin accounts; the dashboard only shows admin-management actions to the owner. Other admin commands include `/admin users`, `/admin changepassword`, `/admin mfa`, and `/admin logout`.

The configured owner (`OWNER_ID`) is automatically signed in to the admin panel without a password. This makes control of the owner's Telegram account the only login barrier; secure it with Telegram's own two-step verification and do not share the account. Other admins set a password of at least eight characters on first login. Admin password and MFA messages are deleted where Telegram permits; do not assume message deletion removes all copies or notifications. Non-owner admins can set up MFA with `/admin mfa` and should store authenticator recovery information safely.

## Export and rebuild a file

For multi-part files, the bot sends the joiner tools when upload completes. Use the **Export parts** button or `/export <id>` to download all parts, `manifest.json`, and the joiner files into the **same folder**. On Windows, run `join_setup.bat`; on a system with Python, run:

```bash
python join_setup.py
```

The joiner checks part sizes and SHA-256 hashes, then verifies the rebuilt file against the original hash. Reassembling an executable or archive does not make it safe to run or extract.
The exported manifest contains only reconstruction metadata; Telegram file, message, and storage-chat identifiers are kept internal to the bot.
Single-part files are exported with their original filename and extension. Files split into multiple parts must be joined with the supplied helper before opening or playing.

## Scanning and security notes

- The bot sends a scan report before upload. An infected verdict blocks upload; suspicious or unknown verdicts do not currently require user confirmation before upload.
- ClamAV signatures and availability depend on the host. A clean result is not proof that a file is harmless; do not run untrusted files.
- Link validation blocks some localhost and private IP addresses, but redirects and DNS rebinding require additional protection. Run this bot only for trusted users and do not treat it as a safe public URL-fetching service.
- Keep the storage channel private. Anyone who can access it may be able to retrieve stored files.
- Keep `.env`, bot tokens, API credentials, `SESSION_STRING`, admin recovery tokens, and database backups private. Rotate credentials immediately if exposed.
- The SQLite database and temporary work directories are local to the host. Persist and back up `data/`; protect it because it contains user and admin state.
- Telegram storage is not a backup. Keep another copy of files that matter.

## Deployment notes

For a persistent 24/7 service, use a VPS or a cloud provider with persistent storage. The `deploy/` folder now contains a focused Colab notebook for each provider:

- [VPS / SSH](deploy/deploy_vps_colab.ipynb)
- [Railway](deploy/deploy_railway_colab.ipynb)
- [Render](deploy/deploy_render_colab.ipynb)
- [Heroku](deploy/deploy_heroku_colab.ipynb)

The original [combined provider notebook](deploy/deploy_colab.ipynb) is still available. Provider setup requirements:

- **VPS:** deploys over SSH after verifying the server host-key fingerprint. The VPS must already have Git, Docker Engine, Docker Compose, and enough persistent disk space. The notebook sends `.env` directly to the VPS with owner-only permissions.
- **Railway:** deploys to an existing Railway service. Before publishing, create and attach a persistent volume mounted at `/data`, and prepare a project token plus the project, environment, and service IDs.
- **Render:** creates a background worker from this repository and provisions a persistent disk mounted at `/data`. Render persistent disks require a paid service plan; check the current price and size the disk for the largest download, temporary parts, and safety reserve.
- **Heroku:** verifies the account email against the API key and can create a personal or Team app in the selected `eu`/`us` region using the `container` stack. App name and Team are optional; leave the app name blank for a random name. App creation does not attach PostgreSQL or start paid dynos. Attach Heroku Postgres before deployment; scale one worker manually after deployment and review current pricing.

Each provider notebook has separate titled sections for Telegram credentials, provider access, app/service setup, repository URL and branch, recovery-token generation, credential initialization, deployment, deployment logs, and logout/credential clearing. The Heroku notebook has a real account-verification step and a separate app-creation button; creating an app is an explicit action and does not provision paid add-ons or dynos. API hashes, bot tokens, SSH passwords, and provider API keys are entered in masked password widgets; ordinary `#@param` values become part of the notebook cell source. Do not save or share a filled notebook. Run the sections in order, initialize the credentials, then click **Deploy**. Initialization is local and does not contact Telegram or a provider; do not use **Run all**. Google Colab is not the always-on bot host.

Heroku uses PostgreSQL for the persistent catalog, part metadata, user approvals, and admin state whenever `DATABASE_URL` is set. Its dyno filesystem remains ephemeral: temporary downloads and Pyrogram session files can disappear on restart, and an in-progress job may be interrupted. Completed file parts are stored in the Telegram channel, not on the dyno. Heroku does not migrate an existing SQLite database; a new Heroku database starts with an empty catalog and users must request access again. Review Heroku Postgres and worker pricing before provisioning/scaling resources.

[`deploy/deploy_any_bot_colab.ipynb`](deploy/deploy_any_bot_colab.ipynb) is a separate generic notebook for other projects.

## Development and tests

Run the test suite from the repository directory:

```bash
python -m pip install pytest
python -m pytest tests -q
```

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE).
