"""Find files with identical content."""

from __future__ import annotations

import fnmatch
import os
import stat
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence

from .util import hash_file, is_within, norm_key, sample_hash

DEFAULT_EXCLUDED_DIRS = (
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "System Volume Information",
    "$RECYCLE.BIN",
)
_DEFAULT_EXCLUDED_LOWER = {name.lower() for name in DEFAULT_EXCLUDED_DIRS}


@dataclass
class FileRecord:
    path: str
    size: int
    mtime_ns: int
    dev: int
    ino: int
    nlink: int


@dataclass
class DuplicateGroup:
    size: int
    digest: str
    keep: FileRecord
    duplicates: List[FileRecord]

    @property
    def recoverable_bytes(self) -> int:
        return self.size * len(self.duplicates)


@dataclass
class ScanResult:
    groups: List[DuplicateGroup] = field(default_factory=list)
    files_scanned: int = 0
    bytes_scanned: int = 0
    errors: List[str] = field(default_factory=list)
    hardlinks_skipped: int = 0

    @property
    def duplicate_files(self) -> int:
        return sum(len(group.duplicates) for group in self.groups)

    @property
    def recoverable_bytes(self) -> int:
        return sum(group.recoverable_bytes for group in self.groups)


def normalize_roots(paths: Sequence[str]) -> List[str]:
    roots: List[str] = []
    seen = set()
    for value in paths:
        expanded = os.path.expandvars(os.path.expanduser(value))
        absolute = os.path.abspath(expanded)
        key = norm_key(absolute)
        if key in seen:
            continue
        seen.add(key)
        roots.append(absolute)
    return roots


def _matches_exclude(full_path: str, name: str, patterns: Sequence[str]) -> bool:
    normalized = full_path.replace("\\", "/")
    for pattern in patterns:
        candidate = pattern.replace("\\", "/")
        if "/" in candidate:
            if fnmatch.fnmatch(normalized, candidate):
                return True
            if fnmatch.fnmatch(normalized.lstrip("./"), candidate.lstrip("./")):
                return True
        elif fnmatch.fnmatch(name, candidate):
            return True
    return False


def _iter_candidate_paths(
    root: str,
    excludes: Sequence[str],
    state_dir: Optional[str],
    errors: List[str],
):
    if os.path.isfile(root):
        yield root
        return
    if not os.path.isdir(root):
        errors.append(f"not found: {root}")
        return

    def onerror(error: OSError) -> None:
        errors.append(f"cannot read {error.filename}: {error.strerror or error}")

    for dirpath, dirnames, filenames in os.walk(
        root, topdown=True, followlinks=False, onerror=onerror
    ):
        if state_dir and is_within(dirpath, state_dir):
            dirnames[:] = []
            continue

        kept = []
        for dirname in dirnames:
            full = os.path.join(dirpath, dirname)
            if os.path.islink(full):
                continue
            if dirname.lower() in _DEFAULT_EXCLUDED_LOWER:
                continue
            if _matches_exclude(full, dirname, excludes):
                continue
            if state_dir and is_within(full, state_dir):
                continue
            kept.append(dirname)
        dirnames[:] = kept

        for filename in filenames:
            full = os.path.join(dirpath, filename)
            if state_dir and is_within(full, state_dir):
                continue
            if _matches_exclude(full, filename, excludes):
                continue
            yield full


def _collect_records(
    roots: Sequence[str],
    excludes: Sequence[str],
    state_dir: Optional[str],
    min_size: int,
    result: ScanResult,
) -> List[FileRecord]:
    records: List[FileRecord] = []
    seen = set()
    for root in roots:
        for path in _iter_candidate_paths(root, excludes, state_dir, result.errors):
            key = norm_key(path)
            if key in seen:
                continue
            seen.add(key)
            try:
                info = os.stat(path, follow_symlinks=False)
            except OSError as error:
                result.errors.append(f"cannot stat {path}: {error.strerror or error}")
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if info.st_size < min_size:
                continue
            record = FileRecord(
                path=os.path.abspath(path),
                size=info.st_size,
                mtime_ns=info.st_mtime_ns,
                dev=info.st_dev,
                ino=info.st_ino,
                nlink=info.st_nlink,
            )
            records.append(record)
            result.files_scanned += 1
            result.bytes_scanned += record.size
    return records


def _keep_key(record: FileRecord, policy: str):
    path_key = (record.path.casefold(), record.path)
    if policy == "oldest":
        return (record.mtime_ns, path_key)
    if policy == "newest":
        return (-record.mtime_ns, path_key)
    if policy == "first":
        return path_key
    raise ValueError(f"unknown keep policy: {policy}")


def scan(
    paths: Sequence[str],
    keep: str = "oldest",
    min_size: int = 1,
    excludes: Sequence[str] = (),
    state_dir: Optional[str] = None,
) -> ScanResult:
    """Scan paths and return groups of byte-identical files.

    The scan is read-only. Files with more than one hardlink are counted but
    not grouped, because moving one path would not reclaim disk space.
    """
    if keep not in ("oldest", "newest", "first"):
        raise ValueError(f"unknown keep policy: {keep}")
    if min_size < 0:
        raise ValueError("min_size cannot be negative")

    result = ScanResult()
    roots = normalize_roots(paths)
    records = _collect_records(roots, excludes, state_dir, min_size, result)

    by_size: Dict[int, List[FileRecord]] = {}
    for record in records:
        by_size.setdefault(record.size, []).append(record)

    groups: List[DuplicateGroup] = []
    for size, size_group in by_size.items():
        if len(size_group) < 2:
            continue

        by_sample: Dict[str, List[FileRecord]] = {}
        for record in size_group:
            try:
                sample = sample_hash(record.path, record.size)
            except OSError as error:
                result.errors.append(f"cannot read {record.path}: {error.strerror or error}")
                continue
            by_sample.setdefault(sample, []).append(record)

        for sample_group in by_sample.values():
            if len(sample_group) < 2:
                continue

            by_digest: Dict[str, List[FileRecord]] = {}
            for record in sample_group:
                try:
                    digest = hash_file(record.path)
                except OSError as error:
                    result.errors.append(f"cannot read {record.path}: {error.strerror or error}")
                    continue
                by_digest.setdefault(digest, []).append(record)

            for digest, digest_group in by_digest.items():
                if len(digest_group) < 2:
                    continue

                usable: List[FileRecord] = []
                inodes = set()
                for record in digest_group:
                    if record.nlink > 1:
                        result.hardlinks_skipped += 1
                        continue
                    inode = (record.dev, record.ino)
                    if record.ino and inode in inodes:
                        result.hardlinks_skipped += 1
                        continue
                    inodes.add(inode)
                    usable.append(record)

                if len(usable) < 2:
                    continue

                usable.sort(key=lambda record: _keep_key(record, keep))
                groups.append(
                    DuplicateGroup(
                        size=size,
                        digest=digest,
                        keep=usable[0],
                        duplicates=usable[1:],
                    )
                )

    groups.sort(key=lambda group: (-group.size, group.keep.path.casefold(), group.keep.path))
    result.groups = groups
    return result
