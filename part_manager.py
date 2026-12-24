#!/usr/bin/env python3
"""Split a large file into Telegram-sized parts and join it back.

Low RAM: streams in 8 MiB chunks. Writes manifest.json with SHA-256
for the original file and for every part, so export can verify and
re-download only a missing/corrupt part.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

CHUNK = 8 * 1024 * 1024
DEFAULT_PART_MIB = 1900  # safe under Telegram's 2 GB userbot/local Bot API limit


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            data = f.read(CHUNK)
            if not data:
                break
            h.update(data)
    return h.hexdigest()


def split_file(src: Path, out_dir: Path, part_mib: int = DEFAULT_PART_MIB) -> Path:
    if not src.is_file():
        raise FileNotFoundError(src)
    out_dir.mkdir(parents=True, exist_ok=True)
    part_size = part_mib * 1024 * 1024
    total = src.stat().st_size
    parts = []
    whole = hashlib.sha256()

    with src.open("rb") as fin:
        index = 1
        while True:
            part_name = f"{src.name}.part{index:03d}"
            part_path = out_dir / part_name
            written = 0
            part_hash = hashlib.sha256()
            with part_path.open("wb") as fout:
                while written < part_size:
                    data = fin.read(min(CHUNK, part_size - written))
                    if not data:
                        break
                    fout.write(data)
                    whole.update(data)
                    part_hash.update(data)
                    written += len(data)
            if written == 0:
                part_path.unlink(missing_ok=True)
                break
            parts.append({
                "index": index,
                "name": part_name,
                "size": written,
                "sha256": part_hash.hexdigest(),
                # Filled by the Telegram bot after upload:
                "telegram_file_id": None,
                "telegram_message_id": None,
                "telegram_chat_id": None,
            })
            print(f"part {index}: {part_name} ({written} bytes)")
            index += 1
            if written < part_size:
                break

    manifest = {
        "version": 1,
        "original_name": src.name,
        "original_size": total,
        "original_sha256": whole.hexdigest(),
        "part_size_mib": part_mib,
        "parts": parts,
    }
    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"done: {len(parts)} parts, manifest: {manifest_path}")
    return manifest_path


def join_parts(manifest_path: Path, out_path: Path | None = None) -> Path:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base = manifest_path.parent
    out_path = out_path or (base / manifest["original_name"])
    whole = hashlib.sha256()

    with out_path.open("wb") as fout:
        for part in sorted(manifest["parts"], key=lambda p: p["index"]):
            part_path = base / part["name"]
            if not part_path.is_file():
                raise FileNotFoundError(f"Missing part: {part['name']}")
            if part_path.stat().st_size != part["size"]:
                raise ValueError(f"Wrong size: {part['name']}")
            if sha256_file(part_path) != part["sha256"]:
                raise ValueError(f"Corrupt part (hash mismatch): {part['name']}")
            with part_path.open("rb") as fin:
                while True:
                    data = fin.read(CHUNK)
                    if not data:
                        break
                    fout.write(data)
                    whole.update(data)
            print(f"joined part {part['index']}: {part['name']}")

    if out_path.stat().st_size != manifest["original_size"]:
        raise ValueError("Joined file size mismatch")
    if whole.hexdigest() != manifest["original_sha256"]:
        raise ValueError("Joined file hash mismatch - do not use this file")
    print(f"OK verified: {out_path}")
    return out_path


def release_storage(manifest_path: Path, original_path: Path | None = None) -> int:
    """Auto-release server storage AFTER Telegram upload is verified.

    Safety rule: delete nothing unless every part in the manifest has a
    telegram_file_id recorded by the bot after a successful upload.
    The small manifest.json is kept as the index for export.
    Returns bytes freed.
    """
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    missing = [p["name"] for p in manifest["parts"] if not p.get("telegram_file_id")]
    if missing:
        raise ValueError(
            "Refusing to release storage, not uploaded yet: " + ", ".join(missing)
        )
    base = manifest_path.parent
    freed = 0
    for part in manifest["parts"]:
        part_path = base / part["name"]
        if part_path.is_file():
            freed += part_path.stat().st_size
            part_path.unlink()
            print(f"released part {part['index']}: {part['name']}")
    if original_path and original_path.is_file():
        freed += original_path.stat().st_size
        original_path.unlink()
        print(f"released original: {original_path.name}")
    print(f"storage released: {freed} bytes (manifest kept)")
    return freed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_split = sub.add_parser("split", help="Split a file into parts")
    p_split.add_argument("file")
    p_split.add_argument("--out", default="parts")
    p_split.add_argument("--part-mib", type=int, default=DEFAULT_PART_MIB,
                         help="1900 for 2GB limit, 3900 for Telegram Premium 4GB")

    p_join = sub.add_parser("join", help="Join parts using manifest.json")
    p_join.add_argument("manifest")
    p_join.add_argument("--out", default=None)

    p_release = sub.add_parser(
        "release", help="Delete local parts/original after Telegram upload")
    p_release.add_argument("manifest")
    p_release.add_argument("--original", default=None)

    args = parser.parse_args()
    try:
        if args.cmd == "split":
            split_file(Path(args.file), Path(args.out), args.part_mib)
        elif args.cmd == "release":
            release_storage(Path(args.manifest),
                            Path(args.original) if args.original else None)
        else:
            join_parts(Path(args.manifest), Path(args.out) if args.out else None)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
