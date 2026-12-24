"""Virus / safety scan before a downloaded file is pushed to Telegram.

Uses ClamAV (clamscan/clamdscan) when installed on the server, plus
hash, file-type, archive-content and zip-bomb checks. The report is
shown to the user first. Infected files are not uploaded.
"""
from __future__ import annotations

import asyncio
import mimetypes
import shutil
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from core import human_size, sha256_file

EXECUTABLE_EXTS = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js",
                   ".jar", ".apk", ".dll", ".scr", ".com"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".xz"}


@dataclass
class ScanReport:
    verdict: str  # clean | suspicious | infected | unknown
    sha256: str
    size: int
    mime: str
    clamav: str
    virustotal: str = ""
    findings: list[str] = field(default_factory=list)

    def format(self, name: str) -> str:
        icon = {"clean": "CLEAN", "suspicious": "SUSPICIOUS",
                "infected": "INFECTED - NOT UPLOADED",
                "unknown": "UNKNOWN - proceed with care"}[self.verdict]
        lines = [
            f"Virus scan report: {icon}",
            f"File: {name} ({human_size(self.size)})",
            f"Type: {self.mime}",
            f"SHA-256: {self.sha256}",
            f"ClamAV: {self.clamav}",
        ]
        if self.virustotal:
            lines.append(f"VirusTotal: {self.virustotal}")
        lines.extend(f"- {f}" for f in self.findings)
        return "\n".join(lines)


def _memory_limit_gb() -> float | None:
    limits: list[int] = []
    for cg_path in (
        Path("/sys/fs/cgroup/memory.max"),
        Path("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
    ):
        try:
            raw = cg_path.read_text(encoding="utf-8").strip()
            if raw.isdigit():
                val = int(raw)
                if 0 < val < (1 << 60):
                    limits.append(val)
        except Exception:
            pass
    try:
        import psutil
        limits.append(psutil.virtual_memory().total)
    except Exception:
        pass
    return (min(limits) / (1024 ** 3)) if limits else None


async def _run_clamav(path: Path) -> tuple[str, bool]:
    exe = shutil.which("clamdscan") or shutil.which("clamscan")
    if not exe:
        return "not installed on server (install clamav for full scan)", False
    if exe.endswith("clamscan"):
        mem_gb = _memory_limit_gb()
        if mem_gb is not None and mem_gb < 1.5:
            return (
                f"skipped (container RAM {mem_gb:.2f} GiB < 1.5 GiB needed for clamscan; "
                "SHA-256 and file-type checks ran)"
            ), False
    args = [exe, "--no-summary"]
    if exe.endswith("clamdscan"):
        args.append("--fdpass")
    args.append(str(path))
    try:
        proc = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT)
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
        text = out.decode(errors="ignore").strip()
        infected = proc.returncode == 1 or "FOUND" in text
        if infected:
            found = [ln for ln in text.splitlines() if "FOUND" in ln]
            return "; ".join(found) or text[-300:], True
        if proc.returncode == 0:
            return "no virus found", False
        return f"scan error: {text[-300:]}", False
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        return "scan timed out after 120s", False
    except Exception as exc:
        return f"scan error: {exc}", False


def _inspect(path: Path) -> list[str]:
    findings: list[str] = []
    suffixes = [s.lower() for s in path.suffixes]
    if len(suffixes) >= 2 and suffixes[-1] in EXECUTABLE_EXTS:
        findings.append(f"Double extension ending in {suffixes[-1]} - check carefully")
    if path.suffix.lower() in EXECUTABLE_EXTS:
        findings.append("Executable/installer file. Only run if you trust the source.")
    try:
        head = path.open("rb").read(4)
    except Exception:
        head = b""
    if head[:2] == b"MZ" and path.suffix.lower() not in EXECUTABLE_EXTS:
        findings.append("Windows executable content with a non-executable name")
    if path.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(path) as zf:
                infos = zf.infolist()
                total_uncompressed = sum(i.file_size for i in infos)
                ratio = total_uncompressed / max(1, path.stat().st_size)
                execs = [i.filename for i in infos
                         if Path(i.filename).suffix.lower() in EXECUTABLE_EXTS]
                findings.append(
                    f"ZIP contains {len(infos)} file(s), "
                    f"{human_size(total_uncompressed)} uncompressed")
                if execs:
                    findings.append("ZIP contains executable(s): "
                                    + ", ".join(execs[:5]))
                if ratio > 100 and total_uncompressed > 100 * 1024 * 1024:
                    findings.append(f"Possible zip bomb: {ratio:.0f}x expansion")
                bad = zf.testzip()
                if bad:
                    findings.append(f"Corrupt ZIP entry: {bad}")
        except zipfile.BadZipFile:
            findings.append("File has .zip name but is not a valid ZIP")
    return findings


async def _check_virustotal(sha256: str, api_key: str) -> tuple[str, str]:
    """Query VirusTotal v3 by SHA-256 hash using ~0 RAM. Returns (summary, status)."""
    if not api_key:
        return "not configured (set VIRUSTOTAL_API_KEY for 70+ engine scan)", "unconfigured"
    try:
        import httpx
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": api_key},
            )
        if resp.status_code == 404:
            return "file hash not in VirusTotal database yet", "unknown"
        if resp.status_code in (401, 403):
            return "invalid VirusTotal API key", "error"
        if resp.status_code == 429:
            return "VirusTotal rate limit reached", "error"
        resp.raise_for_status()
        stats = (
            resp.json()
            .get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        total = mal + susp + harmless + undetected
        if mal > 0:
            return f"{mal}/{total} engines flagged MALICIOUS", "infected"
        if susp > 0:
            return f"{susp}/{total} engines flagged suspicious", "suspicious"
        if total > 0:
            return f"0/{total} detections (clean)", "clean"
        return "no engine results", "unknown"
    except Exception as exc:
        return f"lookup error: {exc}", "error"


async def scan_file(path: Path, virustotal_api_key: str = "") -> ScanReport:
    sha = await asyncio.to_thread(sha256_file, path)
    findings = await asyncio.to_thread(_inspect, path)
    (clamav_text, infected), (vt_text, vt_status) = await asyncio.gather(
        _run_clamav(path),
        _check_virustotal(sha, virustotal_api_key),
    )
    mime = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
    clamav_unavailable = any(
        k in clamav_text for k in ("not installed", "scan error", "skipped", "timed out")
    )
    if infected or vt_status == "infected":
        verdict = "infected"
    elif vt_status == "suspicious" or any(
        "zip bomb" in f or "Double extension" in f or "non-executable name" in f
        for f in findings
    ):
        verdict = "suspicious"
    elif vt_status == "clean" or (not clamav_unavailable and vt_status in ("unconfigured", "clean")):
        verdict = "clean"
    else:
        verdict = "unknown"
    return ScanReport(
        verdict=verdict,
        sha256=sha,
        size=path.stat().st_size,
        mime=mime,
        clamav=clamav_text,
        virustotal=vt_text,
        findings=findings,
    )
