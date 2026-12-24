#!/usr/bin/env python3
"""Run from the repository root before `git push`:  python scripts/check_before_push.py
Stops you if a real secret or .env is about to go to GitHub. Prints no secret values."""
import re, subprocess, sys
from pathlib import Path
root = Path(__file__).resolve().parent.parent
problems = []
patterns = {
 "Telegram bot token": re.compile(r"\b\d{8,}:[A-Za-z0-9_-]{30,}\b"),
 "GitHub token": re.compile(r"\b(ghp|github_pat)_[A-Za-z0-9_]{20,}\b"),
 "Filled secret in file": re.compile(r"(?im)^\s*(BOT_TOKEN|API_HASH|SESSION_STRING|MASTER_TOKEN|PASSWORD)\s*=\s*\S+"),
}
skip_dirs = {".git", "data", "work", "__pycache__", "venv"}
for p in root.rglob("*"):
    if not p.is_file() or any(d in p.parts for d in skip_dirs): continue
    if p.name == ".env":
        problems.append(".env file exists here - it must stay ignored, never pushed"); continue
    if p.suffix.lower() in {".zip", ".png", ".jpg", ".mp4", ".session"}: continue
    try: text = p.read_text(errors="ignore")
    except OSError: continue
    for label, rx in patterns.items():
        if label == "Filled secret in file" and (p.name == ".env.example" or p.suffix.lower() not in {".txt",".md",".yml",".yaml",".json",".ipynb",".example",""}): continue
        for m in rx.finditer(text):
            if p.name == ".env.example" and not m.group(0).split("=",1)[-1].strip(): continue
            problems.append(f"{label} found in {p.relative_to(root)} (value hidden)")
            break
# If this is a git repo, also check what git would actually send
try:
    tracked = subprocess.run(["git","ls-files"],capture_output=True,text=True,timeout=10).stdout.splitlines()
    if ".env" in tracked: problems.append(".env is tracked by git - run: git rm --cached .env")
    staged = subprocess.run(["git","diff","--cached","--name-only"],capture_output=True,text=True,timeout=10).stdout.splitlines()
    if ".env" in staged: problems.append(".env is staged for commit - unstage it before pushing")
except Exception:
    pass
if problems:
    print("STOP - do not push yet:")
    for x in sorted(set(problems)): print(" -", x)
    sys.exit(1)
print("OK - no bot token, API hash, password, or .env found. Safe to push code only.")
