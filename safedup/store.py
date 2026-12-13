"""Quarantine storage, restore, and permanent purge operations."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from .scanner import DuplicateGroup
from .util import atomic_write_json, hash_file, is_within, new_run_id, now_iso, safe_name

MANIFEST_NAME = "manifest.json"
MANIFEST_VERSION = 1


def default_state_dir() -> str:
    env = os.environ.get("SAFEDUP_STATE_DIR")
    if env:
        return os.path.abspath(os.path.expanduser(os.path.expandvars(env)))
    return os.path.join(os.path.expanduser("~"), ".safedup")


def _quarantine_root(state_dir: str) -> str:
    return os.path.join(os.path.abspath(state_dir), "quarantine")


def _validate_run_id(run_id: str) -> None:
    if not run_id or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}", run_id):
        raise ValueError(f"invalid run id: {run_id!r}")
    if run_id in (".", ".."):
        raise ValueError(f"invalid run id: {run_id!r}")


def get_run_dir(state_dir: str, run_id: str) -> str:
    _validate_run_id(run_id)
    qroot = _quarantine_root(state_dir)
    run_dir = os.path.abspath(os.path.join(qroot, run_id))
    qroot_real = os.path.realpath(qroot)
    if (
        not is_within(run_dir, qroot)
        or os.path.islink(run_dir)
        or not is_within(os.path.realpath(run_dir), qroot_real)
    ):
        raise ValueError("run path escapes the quarantine directory")
    return run_dir


def _manifest_path(run_dir: str) -> str:
    return os.path.join(run_dir, MANIFEST_NAME)


def _write_manifest(run_dir: str, manifest: Dict[str, Any]) -> None:
    atomic_write_json(Path(_manifest_path(run_dir)), manifest)


def load_manifest(run_dir: str) -> Dict[str, Any]:
    with open(_manifest_path(run_dir), "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("manifest is not an object")
    if data.get("version") != MANIFEST_VERSION:
        raise ValueError(f"unsupported manifest version: {data.get('version')!r}")
    if not isinstance(data.get("files"), list):
        raise ValueError("manifest has no file list")
    return data


def iter_run_dirs(state_dir: str) -> List[str]:
    qroot = _quarantine_root(state_dir)
    if not os.path.isdir(qroot):
        return []
    run_dirs: List[str] = []
    try:
        with os.scandir(qroot) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    run_dirs.append(entry.path)
    except OSError:
        return []
    run_dirs.sort(key=lambda path: os.path.basename(path), reverse=True)
    return run_dirs


def find_latest_run(state_dir: str) -> Optional[str]:
    # Return the newest run even if its manifest is unreadable. The caller
    # reports the error instead of silently undoing an older run.
    for run_dir in iter_run_dirs(state_dir):
        if os.path.isfile(_manifest_path(run_dir)):
            return run_dir
    return None


def _allocate_run_dir(state_dir: str) -> str:
    qroot = _quarantine_root(state_dir)
    os.makedirs(qroot, exist_ok=True)
    for _ in range(20):
        run_id = new_run_id()
        run_dir = get_run_dir(state_dir, run_id)
        try:
            os.makedirs(run_dir, exist_ok=False)
            os.makedirs(os.path.join(run_dir, "files"), exist_ok=False)
            return run_dir
        except FileExistsError:
            continue
    raise RuntimeError("could not allocate a quarantine run directory")


def _unlink_quiet(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _move_one(run_dir: str, entry: Dict[str, Any]) -> tuple:
    original = entry.get("original")
    expected_size = entry.get("size")
    expected_digest = entry.get("sha256")
    qrel = entry.get("quarantine")
    if not isinstance(original, str) or not isinstance(qrel, str):
        return "failed", "invalid manifest entry"
    if not isinstance(expected_size, int) or not isinstance(expected_digest, str):
        return "failed", "invalid manifest entry"

    files_dir = os.path.abspath(os.path.join(run_dir, "files"))
    qpath = os.path.abspath(os.path.join(run_dir, qrel))
    if not is_within(qpath, files_dir):
        return "failed", "quarantine path escapes the run directory"
    if os.path.islink(qpath):
        return "failed", "quarantine path is a symlink"

    try:
        before = os.stat(original, follow_symlinks=False)
    except OSError as error:
        return "skipped", f"cannot stat original: {error.strerror or error}"
    if not stat.S_ISREG(before.st_mode):
        return "skipped", "original is not a regular file"
    if before.st_size != expected_size:
        return "skipped", "size changed since the scan"
    if before.st_nlink > 1:
        return "skipped", "file has multiple hardlinks"

    try:
        actual = hash_file(original)
    except OSError as error:
        return "skipped", f"cannot read original: {error.strerror or error}"
    if actual != expected_digest:
        return "skipped", "content changed since the scan"

    try:
        after = os.stat(original, follow_symlinks=False)
    except OSError as error:
        return "skipped", f"cannot stat original: {error.strerror or error}"
    if (
        after.st_size != before.st_size
        or after.st_mtime_ns != before.st_mtime_ns
        or after.st_ino != before.st_ino
        or after.st_dev != before.st_dev
    ):
        return "skipped", "file changed while hashing"

    temp = qpath + ".part"
    try:
        shutil.copy2(original, temp)
        try:
            with open(temp, "rb+") as handle:
                os.fsync(handle.fileno())
        except OSError:
            pass
    except OSError as error:
        _unlink_quiet(temp)
        return "failed", f"cannot copy file: {error.strerror or error}"

    try:
        copied_size = os.path.getsize(temp)
        copied_hash = hash_file(temp)
    except OSError as error:
        _unlink_quiet(temp)
        return "failed", f"cannot verify copy: {error.strerror or error}"
    if copied_size != expected_size or copied_hash != expected_digest:
        _unlink_quiet(temp)
        return "failed", "copy verification failed"

    try:
        os.replace(temp, qpath)
    except OSError as error:
        _unlink_quiet(temp)
        return "failed", f"cannot move into quarantine: {error.strerror or error}"

    try:
        final = os.stat(original, follow_symlinks=False)
    except OSError as error:
        return "failed", (
            f"original disappeared before removal: {error.strerror or error}; "
            "copy kept in quarantine"
        )
    if (
        final.st_size != before.st_size
        or final.st_mtime_ns != before.st_mtime_ns
        or final.st_ino != before.st_ino
        or final.st_dev != before.st_dev
    ):
        return "failed", "file changed before removal; copy kept in quarantine"

    try:
        os.unlink(original)
    except OSError as error:
        return "failed", (
            f"could not remove original: {error.strerror or error}; "
            "copy kept in quarantine"
        )

    return "moved", None


def _verify_keep(group: DuplicateGroup) -> Optional[str]:
    """Confirm that at least one scanned copy still has the expected content."""
    keep = group.keep
    try:
        info = os.stat(keep.path, follow_symlinks=False)
    except OSError as error:
        return f"keep file is missing or unreadable: {error.strerror or error}"
    if not stat.S_ISREG(info.st_mode):
        return "keep file is not a regular file"
    if info.st_size != group.size:
        return "keep file size changed since the scan"
    try:
        digest = hash_file(keep.path)
    except OSError as error:
        return f"cannot read keep file: {error.strerror or error}"
    if digest != group.digest:
        return "keep file content changed since the scan"
    return None


def quarantine_groups(
    state_dir: str,
    roots: Sequence[str],
    keep_policy: str,
    groups: Sequence[DuplicateGroup],
    log: Optional[Callable[[str], None]] = None,
) -> Optional[Dict[str, Any]]:
    planned = sum(len(group.duplicates) for group in groups)
    if planned == 0:
        return None

    run_dir = _allocate_run_dir(state_dir)
    run_id = os.path.basename(run_dir)

    entries: List[Dict[str, Any]] = []
    plan: List[tuple] = []
    index = 1
    for group in groups:
        group_pairs: List[tuple] = []
        for record in group.duplicates:
            name = f"{index:04d}_{safe_name(os.path.basename(record.path))}"
            entry = {
                "original": record.path,
                "quarantine": "files/" + name,
                "size": record.size,
                "sha256": group.digest,
                "mtime_ns": record.mtime_ns,
                "status": "planned",
                "error": None,
                "restored_at": None,
            }
            entries.append(entry)
            group_pairs.append((entry, record))
            index += 1
        plan.append((group, group_pairs))

    manifest: Dict[str, Any] = {
        "version": MANIFEST_VERSION,
        "run_id": run_id,
        "created_at": now_iso(),
        "status": "in_progress",
        "keep_policy": keep_policy,
        "roots": list(roots),
        "files": entries,
    }
    _write_manifest(run_dir, manifest)

    moved = 0
    failed = 0
    moved_bytes = 0
    for group, group_pairs in plan:
        keep_error = _verify_keep(group)
        for entry, _record in group_pairs:
            if keep_error:
                status, error = "skipped", keep_error
            else:
                try:
                    status, error = _move_one(run_dir, entry)
                except Exception as error:  # one bad file must not stop the run
                    status, error = "failed", f"unexpected error: {error}"
            entry["status"] = status
            entry["error"] = error
            if status == "moved":
                moved += 1
                moved_bytes += int(entry["size"])
                if log:
                    log(
                        "moved: "
                        + entry["original"]
                        + " -> "
                        + os.path.normpath(os.path.join(run_dir, entry["quarantine"]))
                    )
            else:
                failed += 1
                if log:
                    log(f"{status}: {entry['original']} ({error})")
            _write_manifest(run_dir, manifest)

    if moved == 0:
        manifest["status"] = "failed"
    elif failed == 0:
        manifest["status"] = "complete"
    else:
        manifest["status"] = "partial"
    manifest["finished_at"] = now_iso()
    _write_manifest(run_dir, manifest)

    return {
        "run_id": run_id,
        "run_dir": run_dir,
        "moved": moved,
        "failed": failed,
        "bytes": moved_bytes,
        "status": manifest["status"],
    }


def _safe_quarantine_path(run_dir: str, qrel: Any) -> str:
    if not isinstance(qrel, str):
        raise ValueError("invalid quarantine path")
    files_dir = os.path.abspath(os.path.join(run_dir, "files"))
    if os.path.islink(files_dir):
        raise ValueError("quarantine files directory is a symlink")
    qpath = os.path.abspath(os.path.join(run_dir, qrel))
    if not is_within(qpath, files_dir):
        raise ValueError("quarantine path escapes the run directory")
    if os.path.islink(qpath):
        raise ValueError("quarantine path is a symlink")
    real_files = os.path.realpath(files_dir)
    if not is_within(os.path.realpath(qpath), real_files):
        raise ValueError("quarantine path escapes the run directory")
    return qpath


def _restore_one(qpath: str, original: str, mtime_ns: Any, expected_digest: str) -> None:
    parent = os.path.dirname(original)
    if not parent:
        parent = os.getcwd()
    os.makedirs(parent, exist_ok=True)
    if not os.path.isdir(parent):
        raise OSError(f"destination parent is not a directory: {parent}")
    if os.path.lexists(original):
        raise FileExistsError("destination already exists")

    fd, temp = tempfile.mkstemp(prefix=".safedup-restore-", dir=parent)
    os.close(fd)
    try:
        shutil.copy2(qpath, temp)
        if os.path.getsize(temp) != os.path.getsize(qpath):
            raise OSError("restored size does not match")
        if hash_file(temp) != expected_digest:
            raise OSError("restored content does not match")

        try:
            os.link(temp, original)
        except FileExistsError:
            raise
        except OSError:
            # Fallback for filesystems without hardlink support. Create the
            # destination exclusively so an existing file is never replaced.
            target = open(original, "xb")
            try:
                with target:
                    with open(temp, "rb") as source:
                        shutil.copyfileobj(source, target)
                    target.flush()
                    os.fsync(target.fileno())
                if os.path.getsize(original) != os.path.getsize(qpath):
                    raise OSError("restored size does not match")
                if hash_file(original) != expected_digest:
                    raise OSError("restored content does not match")
            except Exception:
                _unlink_quiet(original)
                raise
        else:
            try:
                os.unlink(temp)
                temp = ""
            except OSError:
                pass

        if isinstance(mtime_ns, int):
            try:
                os.utime(original, ns=(mtime_ns, mtime_ns))
            except OSError:
                pass
    finally:
        if temp:
            _unlink_quiet(temp)


def undo_run(
    run_dir: str,
    dry_run: bool = False,
    log: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    manifest = load_manifest(run_dir)
    results: Dict[str, Any] = {
        "run_id": manifest.get("run_id", os.path.basename(run_dir)),
        "dry_run": dry_run,
        "already_undone": False,
        "restored": [],
        "skipped": [],
        "failed": [],
    }
    if manifest.get("status") == "undone":
        results["already_undone"] = True
        return results

    changed = False
    for entry in manifest["files"]:
        status = entry.get("status")
        if status == "restored":
            continue
        if status not in ("moved", "planned", "failed"):
            continue

        original = entry.get("original")
        if not isinstance(original, str):
            results["failed"].append({"original": None, "reason": "invalid manifest entry"})
            continue
        try:
            qpath = _safe_quarantine_path(run_dir, entry.get("quarantine"))
        except ValueError as error:
            results["failed"].append({"original": original, "reason": str(error)})
            continue

        if not os.path.isfile(qpath):
            if status == "moved":
                results["skipped"].append(
                    {"original": original, "reason": "quarantine file is missing"}
                )
            continue

        try:
            if os.path.getsize(qpath) != entry.get("size"):
                raise ValueError("quarantine file size changed")
            digest = hash_file(qpath)
            if digest != entry.get("sha256"):
                raise ValueError("quarantine file content changed")
        except (OSError, ValueError) as error:
            results["failed"].append({"original": original, "reason": str(error)})
            continue

        if os.path.lexists(original):
            results["skipped"].append(
                {"original": original, "reason": "destination already exists"}
            )
            continue

        if dry_run:
            results["restored"].append(
                {"original": original, "quarantine": qpath, "dry_run": True}
            )
            if log:
                log(f"would restore: {original}")
            continue

        try:
            _restore_one(qpath, original, entry.get("mtime_ns"), digest)
        except Exception as error:
            results["failed"].append({"original": original, "reason": str(error)})
            if log:
                log(f"failed: {original} ({error})")
            continue

        entry["status"] = "restored"
        entry["restored_at"] = now_iso()
        changed = True
        results["restored"].append({"original": original, "quarantine": qpath})
        if log:
            log(f"restored: {original}")
        _write_manifest(run_dir, manifest)
        try:
            os.unlink(qpath)
        except OSError as error:
            results["restored"][-1]["warning"] = (
                f"could not remove quarantine copy: {error.strerror or error}"
            )

    if not dry_run:
        remaining = [e for e in manifest["files"] if e.get("status") == "moved"]
        restored_any = any(e.get("status") == "restored" for e in manifest["files"])
        if not remaining and restored_any and manifest.get("status") != "undone":
            manifest["status"] = "undone"
            manifest["undone_at"] = now_iso()
            changed = True
        if changed:
            _write_manifest(run_dir, manifest)

    return results


def purge_run(run_dir: str, dry_run: bool = True) -> Dict[str, Any]:
    manifest = load_manifest(run_dir)
    result: Dict[str, Any] = {
        "run_id": manifest.get("run_id", os.path.basename(run_dir)),
        "dry_run": dry_run,
        "deleted": 0,
        "bytes": 0,
        "failed": [],
        "skipped": [],
        "removed": False,
    }
    if manifest.get("status") == "in_progress":
        raise ValueError("run is still in progress; undo or inspect it first")

    for entry in manifest["files"]:
        status = entry.get("status")
        if status not in ("moved", "failed", "restored"):
            continue
        original = entry.get("original")
        try:
            qpath = _safe_quarantine_path(run_dir, entry.get("quarantine"))
        except ValueError as error:
            result["failed"].append(
                {"quarantine": entry.get("quarantine"), "reason": str(error)}
            )
            continue
        if not os.path.isfile(qpath):
            continue

        if (
            status in ("failed", "restored")
            and isinstance(original, str)
            and not os.path.lexists(original)
        ):
            result["skipped"].append(
                {
                    "quarantine": qpath,
                    "reason": "original is missing; keeping the only copy",
                }
            )
            continue

        size = entry.get("size")
        if not isinstance(size, int):
            size = 0
        if dry_run:
            result["deleted"] += 1
            result["bytes"] += size
            continue
        try:
            os.unlink(qpath)
            result["deleted"] += 1
            result["bytes"] += size
        except OSError as error:
            result["failed"].append(
                {"quarantine": qpath, "reason": error.strerror or str(error)}
            )

    if dry_run:
        return result

    if not result["failed"] and not result["skipped"]:
        files_dir = os.path.join(run_dir, "files")
        try:
            os.rmdir(files_dir)
        except OSError:
            pass
        if not os.path.exists(files_dir) or not os.listdir(files_dir):
            try:
                os.unlink(_manifest_path(run_dir))
                os.rmdir(run_dir)
                result["removed"] = True
            except OSError as error:
                result["failed"].append(
                    {"run_dir": run_dir, "reason": error.strerror or str(error)}
                )
    return result


def list_runs(state_dir: str) -> List[Dict[str, Any]]:
    infos: List[Dict[str, Any]] = []
    for run_dir in iter_run_dirs(state_dir):
        try:
            manifest = load_manifest(run_dir)
        except (OSError, ValueError, json.JSONDecodeError) as error:
            infos.append(
                {
                    "run_id": os.path.basename(run_dir),
                    "error": str(error),
                    "run_dir": run_dir,
                }
            )
            continue

        counts: Dict[str, int] = {}
        total = 0
        for entry in manifest["files"]:
            status = entry.get("status", "unknown")
            counts[status] = counts.get(status, 0) + 1
            if status in ("moved", "restored"):
                size = entry.get("size", 0)
                if isinstance(size, int):
                    total += size

        infos.append(
            {
                "run_id": manifest.get("run_id", os.path.basename(run_dir)),
                "created_at": manifest.get("created_at"),
                "status": manifest.get("status"),
                "files": len(manifest["files"]),
                "moved": counts.get("moved", 0),
                "restored": counts.get("restored", 0),
                "failed": counts.get("failed", 0),
                "bytes": total,
                "roots": manifest.get("roots", []),
                "run_dir": run_dir,
            }
        )
    return infos
