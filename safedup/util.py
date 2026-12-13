"""Small helpers shared by the scanner and the quarantine store."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

CHUNK_SIZE = 1024 * 1024
SAMPLE_SIZE = 64 * 1024


def human_size(n: int) -> str:
    """Return a compact binary size such as 12.4 MiB."""
    if n < 0:
        raise ValueError("size cannot be negative")
    if n < 1024:
        return f"{n} B"
    value = float(n)
    for unit in ("KiB", "MiB", "GiB", "TiB", "PiB"):
        value /= 1024.0
        if value < 1024.0 or unit == "PiB":
            return f"{value:.1f} {unit}"
    return f"{value:.1f} PiB"


def parse_size(text: str) -> int:
    """Parse 10, 10B, 10K, 10KiB, 10MB and similar forms."""
    value = text.strip().lower().replace(" ", "")
    match = re.fullmatch(r"(\d+)([kmgtp]?i?b?)", value)
    if not match:
        raise ValueError(f"invalid size: {text!r}")
    number = int(match.group(1))
    suffix = match.group(2)
    multipliers = {
        "": 1,
        "b": 1,
        "k": 1024,
        "kb": 1024,
        "kib": 1024,
        "m": 1024 ** 2,
        "mb": 1024 ** 2,
        "mib": 1024 ** 2,
        "g": 1024 ** 3,
        "gb": 1024 ** 3,
        "gib": 1024 ** 3,
        "t": 1024 ** 4,
        "tb": 1024 ** 4,
        "tib": 1024 ** 4,
        "p": 1024 ** 5,
        "pb": 1024 ** 5,
        "pib": 1024 ** 5,
    }
    multiplier = multipliers.get(suffix)
    if multiplier is None:
        raise ValueError(f"invalid size: {text!r}")
    return number * multiplier


def parse_duration(text: str) -> int:
    """Parse 30s, 15m, 12h, 30d or 2w into seconds."""
    value = text.strip().lower().replace(" ", "")
    match = re.fullmatch(r"(\d+)([smhdw])", value)
    if not match:
        raise ValueError(f"invalid duration: {text!r}")
    number = int(match.group(1))
    unit = match.group(2)
    seconds = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
    return number * seconds


def hash_file(path: str, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the full SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def sample_hash(path: str, size: int) -> str:
    """Hash the size plus the start and end of a file.

    This is only a cheap filter. A full SHA-256 digest is calculated before
    files are grouped or moved.
    """
    digest = hashlib.sha256()
    digest.update(str(size).encode("ascii"))
    with open(path, "rb") as handle:
        if size <= SAMPLE_SIZE * 2:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
        else:
            digest.update(handle.read(SAMPLE_SIZE))
            handle.seek(-SAMPLE_SIZE, os.SEEK_END)
            digest.update(handle.read(SAMPLE_SIZE))
    return digest.hexdigest()


def atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    """Write JSON to a sibling temp file, flush it, then replace the target."""
    temp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(2)}.tmp")
    try:
        with open(temp, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    finally:
        if temp.exists():
            try:
                temp.unlink()
            except OSError:
                pass


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def new_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    return f"{stamp}-{secrets.token_hex(2)}"


def safe_name(name: str) -> str:
    """Turn a file name into a short name that is safe inside a quarantine."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip(" .")
    if not cleaned:
        cleaned = "file"
    return cleaned[:80]


def norm_key(path: str) -> str:
    """Normalize a path for duplicate detection and comparisons."""
    return os.path.normcase(os.path.abspath(path))


def is_within(child: str, parent: str) -> bool:
    """Return True if child is parent or lies below it.

    Paths on different Windows drives are never within each other.
    """
    child_abs = os.path.normcase(os.path.abspath(child))
    parent_abs = os.path.normcase(os.path.abspath(parent))
    try:
        return os.path.commonpath([child_abs, parent_abs]) == parent_abs
    except ValueError:
        return False


def format_mtime(mtime_ns: int) -> str:
    return datetime.fromtimestamp(mtime_ns / 1_000_000_000).strftime("%Y-%m-%d %H:%M:%S")
