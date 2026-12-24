#!/usr/bin/env python3
"""Put this file in the same folder as manifest.json + .part files.
Run it (or double-click join_setup.bat on Windows) to rebuild the
original setup file and verify its SHA-256.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from part_manager import join_parts

if __name__ == "__main__":
    folder = Path(__file__).parent
    manifest = folder / "manifest.json"
    if not manifest.is_file():
        print("manifest.json not found in this folder.")
        input("Press Enter to exit...")
        raise SystemExit(1)
    try:
        out = join_parts(manifest)
        print(f"\nReady: {out.name}")
    except Exception as exc:
        print(f"\nERROR: {exc}")
        print("Download the missing/corrupt part again, then re-run.")
    input("Press Enter to exit...")
