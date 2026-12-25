import asyncio
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

from core import (Config, Database, process_local_file, progress_bar,
                 available_video_heights, infer_filename_extension,
                 safe_video_error_message, sanitize_filename, validate_url,
                 video_format_selector)


class FakeUploader:
    def __init__(self):
        self.uploads = []

    async def upload_part(self, path: Path, caption: str) -> dict:
        self.uploads.append((path.name, path.stat().st_size, caption))
        return {"file_id": f"fid-{len(self.uploads)}",
                "message_id": 1000 + len(self.uploads), "chat_id": -100123}


def make_cfg(tmp: Path) -> Config:
    return Config(api_id=1, api_hash="x", bot_token="t", owner_id=1,
                  storage_chat_id=-100123, work_dir=tmp / "work",
                  db_path=tmp / "index.db", part_mib=1, upload_workers=2)


def test_validate_and_sanitize():
    assert validate_url("https://example.com/setup.iso").endswith("setup.iso")
    for bad in ("ftp://example.com/x", "http://127.0.0.1/x", "http://192.168.1.1/x"):
        try:
            validate_url(bad)
            raise AssertionError(f"should block {bad}")
        except ValueError:
            pass
    assert sanitize_filename("../a/b:c.iso") == "a_b_c.iso"


def test_unknown_size_progress_bar_shows_download_activity():
    initial = progress_bar(0, 0)
    after_one_chunk = progress_bar(1024 * 1024, 0)

    assert initial != after_one_chunk
    assert initial.endswith("] ?")


def test_infer_extension_for_extensionless_media_filename():
    assert infer_filename_extension("ZrYxhByb", "video/mp4") == "ZrYxhByb.mp4"
    assert infer_filename_extension("video.webm", "video/mp4") == "video.webm"
    assert infer_filename_extension("watch", "text/html") == "watch"


def test_available_video_qualities_and_format_selectors():
    info = {"formats": [
        {"height": 360, "vcodec": "avc1"},
        {"height": 720, "vcodec": "avc1"},
        {"height": 720, "vcodec": "vp9"},
        {"height": None, "vcodec": "none"},
    ]}
    assert available_video_heights(info) == [720, 360]
    assert video_format_selector(720) == (
        "bestvideo[height<=720]+bestaudio/best[height<=720]")
    assert video_format_selector() == "bestvideo+bestaudio/best"


def test_video_cookie_errors_do_not_recommend_sharing_browser_cookies():
    message = safe_video_error_message(
        "Sign in to confirm you are not a bot. Use cookies-from-browser.")

    assert "does not accept browser cookies" in message
    assert "cookies-from-browser" not in message


def test_pipeline_split_upload_auto_release(tmp_path):
    cfg = make_cfg(tmp_path)
    db = Database(cfg.db_path)
    job = tmp_path / "job"
    job.mkdir()
    src = job / "setup.bin"
    src.write_bytes(os.urandom(2_600_000))  # 3 parts at 1 MiB
    uploader = FakeUploader()
    progress_updates = []

    async def progress(text: str) -> None:
        progress_updates.append(text)

    file_id = asyncio.run(process_local_file(src, "https://example.com/setup.bin",
                                             cfg, db, uploader, progress))
    row = db.get_file(file_id)
    assert row["status"] == "completed"
    assert len(db.get_parts(file_id)) == 3
    assert all(p["tg_file_id"] for p in db.get_parts(file_id))
    assert any(text.startswith("Hashing setup.bin\n") for text in progress_updates)
    assert any(text.startswith("Preparing part 1/3: setup.bin\n")
               for text in progress_updates)
    # Auto-release: original, parts, and job folder are gone.
    assert not src.exists()
    assert not job.exists()
    # 3 parts + manifest uploaded.
    assert len(uploader.uploads) == 4
    manifest = db.manifest(file_id)
    assert manifest["original_name"] == "setup.bin"
    assert len(manifest["parts"]) == 3
    assert manifest["parts"][0]["telegram_file_id"] == "fid-1"
    public_manifest = db.manifest(file_id, include_telegram_metadata=False)
    assert set(public_manifest["parts"][0]) == {
        "index", "name", "size", "sha256"}
    assert all(not key.startswith("telegram_")
               for part in public_manifest["parts"] for key in part)


def test_single_part_upload_keeps_original_filename(tmp_path):
    cfg = make_cfg(tmp_path)
    db = Database(cfg.db_path)
    job = tmp_path / "single"
    job.mkdir()
    src = job / "ZrYxhByb.mp4"
    src.write_bytes(b"video data")
    uploader = FakeUploader()

    file_id = asyncio.run(process_local_file(
        src, "https://example.com/ZrYxhByb.mp4", cfg, db, uploader))

    assert db.get_parts(file_id)[0]["name"] == "ZrYxhByb.mp4"
    assert uploader.uploads[0][0] == "ZrYxhByb.mp4"


def test_duplicate_hash_releases_local_copy(tmp_path):
    cfg = make_cfg(tmp_path)
    db = Database(cfg.db_path)
    data = os.urandom(100_000)
    ids = []
    for name in ("a.bin", "b.bin"):
        job = tmp_path / name
        job.mkdir()
        src = job / name
        src.write_bytes(data)
        ids.append(asyncio.run(process_local_file(
            src, f"https://example.com/{name}", cfg, db, FakeUploader())))
        assert not src.exists()
    assert ids[0] == ids[1]  # second one detected as duplicate
