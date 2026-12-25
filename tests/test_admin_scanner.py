import asyncio
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "app"))

from auth import (generate_master_token, generate_totp_secret, hash_password,
                  hash_token, totp_code, verify_master_token, verify_password,
                  verify_totp)
from core import Database
from scanner import scan_file


def test_password_hash_and_change():
    stored = hash_password("old-password-123")
    assert verify_password("old-password-123", stored)
    assert not verify_password("wrong", stored)
    assert "old-password" not in stored


def test_master_token_hash_only():
    token = generate_master_token()
    assert verify_master_token(token, hash_token(token))
    assert not verify_master_token("master_wrong", hash_token(token))


def test_totp_30_second_code():
    secret = generate_totp_secret()
    code = totp_code(secret, timestamp=1_700_000_000)
    assert len(code) == 6
    assert verify_totp(secret, code, timestamp=1_700_000_000)
    assert not verify_totp(secret, "000000", timestamp=1_700_000_000)


def test_owner_cannot_be_removed(tmp_path):
    db = Database(tmp_path / "index.db")
    db.ensure_owner(111)
    db.upsert_user(222, "normal")
    db.set_user(222, status="approved")
    assert db.remove_user(111, owner_id=111) is False
    assert db.get_user(111)["role"] == "owner"
    assert db.remove_user(222, owner_id=111) is True
    assert db.get_user(222) is None


def test_user_identifier_resolves_ids_and_unique_usernames(tmp_path):
    db = Database(tmp_path / "index.db")
    db.upsert_user(222, "Alice_123")

    assert db.resolve_user_identifier("222") == 222
    assert db.resolve_user_identifier("@222") == 222
    assert db.resolve_user_identifier("@alice_123") == 222
    assert db.resolve_user_identifier("@unknown_user") is None
    assert db.resolve_user_identifier("-222") is None

    db.upsert_user(333, "Alice_123")
    assert db.resolve_user_identifier("@Alice_123") is None


def test_scanner_zip_with_exe_report(tmp_path):
    path = tmp_path / "setup.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("setup.exe", b"MZ" + b"\x00" * 100)
        zf.writestr("readme.txt", "hello")
    report = asyncio.run(scan_file(path))
    assert report.sha256
    assert any("ZIP contains" in f for f in report.findings)
    assert any("executable" in f.lower() for f in report.findings)
    assert report.verdict in ("clean", "unknown", "suspicious")
    assert "Virus scan report" in report.format(path.name)
