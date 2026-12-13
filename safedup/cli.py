"""Command line interface for safedup."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .scanner import ScanResult, normalize_roots, scan
from .store import (
    MANIFEST_NAME,
    default_state_dir,
    find_latest_run,
    get_run_dir,
    list_runs,
    load_manifest,
    purge_run,
    quarantine_groups,
    undo_run,
)
from .util import format_mtime, human_size, parse_duration, parse_iso, parse_size


def _plural(count: int, singular: str, plural: Optional[str] = None) -> str:
    if count == 1:
        return singular
    return plural if plural is not None else singular + "s"


def _size_arg(value: str) -> int:
    try:
        return parse_size(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error))


def _duration_arg(value: str) -> int:
    try:
        return parse_duration(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error))


def _configure_output() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def _resolve_state_dir(value: Optional[str]) -> str:
    if value:
        return os.path.abspath(os.path.expanduser(os.path.expandvars(value)))
    return os.path.abspath(os.path.expanduser(default_state_dir()))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="safedup",
        description="Find duplicate files and move them to a reversible quarantine.",
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser(
        "scan", help="find duplicate files (read-only unless --quarantine is used)"
    )
    scan_parser.add_argument("paths", nargs="+", metavar="PATH")
    scan_parser.add_argument(
        "--keep",
        choices=("oldest", "newest", "first"),
        default="oldest",
        help="which file to keep in each group (default: oldest)",
    )
    scan_parser.add_argument(
        "--min-size",
        type=_size_arg,
        default=None,
        help="ignore files smaller than this size, for example 1MB",
    )
    scan_parser.add_argument(
        "--include-empty",
        action="store_true",
        help="include zero-byte files (same as --min-size 0)",
    )
    scan_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="skip names or paths matching a glob; repeatable",
    )
    scan_parser.add_argument(
        "--quarantine",
        action="store_true",
        help="move duplicates into the quarantine instead of only reporting them",
    )
    scan_parser.add_argument("--state-dir", default=None, help="quarantine location")
    scan_parser.add_argument("--json", action="store_true", help="print JSON")
    scan_parser.add_argument("--quiet", action="store_true", help="hide per-file output")
    scan_parser.add_argument(
        "--fail-on-duplicates",
        action="store_true",
        help="exit with status 1 if any duplicate group is found",
    )
    scan_parser.set_defaults(func=cmd_scan)

    undo_parser = subparsers.add_parser("undo", help="restore files from a quarantine run")
    undo_parser.add_argument("run_id", nargs="?", help="run id (default: latest run)")
    undo_parser.add_argument("--state-dir", default=None, help="quarantine location")
    undo_parser.add_argument("--dry-run", action="store_true", help="only show what would happen")
    undo_parser.add_argument("--json", action="store_true", help="print JSON")
    undo_parser.set_defaults(func=cmd_undo)

    runs_parser = subparsers.add_parser("runs", help="list quarantine runs")
    runs_parser.add_argument("--state-dir", default=None, help="quarantine location")
    runs_parser.add_argument("--json", action="store_true", help="print JSON")
    runs_parser.set_defaults(func=cmd_runs)

    purge_parser = subparsers.add_parser(
        "purge", help="permanently delete quarantined files"
    )
    purge_parser.add_argument("run_id", nargs="?", help="run id to purge")
    purge_parser.add_argument("--all", action="store_true", help="purge every finished run")
    purge_parser.add_argument(
        "--older-than",
        type=_duration_arg,
        default=None,
        metavar="DURATION",
        help="purge finished runs older than 30d, 12h and so on",
    )
    purge_parser.add_argument("--state-dir", default=None, help="quarantine location")
    purge_parser.add_argument("--yes", action="store_true", help="actually delete")
    purge_parser.add_argument("--json", action="store_true", help="print JSON")
    purge_parser.set_defaults(func=cmd_purge)

    return parser


def _scan_payload(
    result: ScanResult,
    roots: Sequence[str],
    quarantine_result: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "dry_run": quarantine_result is None,
        "roots": list(roots),
        "groups": [
            {
                "size": group.size,
                "sha256": group.digest,
                "keep": {
                    "path": group.keep.path,
                    "mtime_ns": group.keep.mtime_ns,
                },
                "duplicates": [
                    {"path": record.path, "mtime_ns": record.mtime_ns}
                    for record in group.duplicates
                ],
                "recoverable_bytes": group.recoverable_bytes,
            }
            for group in result.groups
        ],
        "summary": {
            "groups": len(result.groups),
            "duplicate_files": result.duplicate_files,
            "recoverable_bytes": result.recoverable_bytes,
            "files_scanned": result.files_scanned,
            "bytes_scanned": result.bytes_scanned,
            "hardlinks_skipped": result.hardlinks_skipped,
            "errors": len(result.errors),
        },
        "errors": result.errors,
        "quarantine": quarantine_result,
    }


def _print_scan_report(
    result: ScanResult, dry_run: bool, quiet: bool
) -> None:
    print(
        f"Scanned {result.files_scanned:,} "
        f"{_plural(result.files_scanned, 'file')} "
        f"({human_size(result.bytes_scanned)})."
    )
    if not result.groups:
        print("No duplicates found.")
        return
    print(
        f"Found {len(result.groups)} duplicate "
        f"{_plural(len(result.groups), 'group')}: "
        f"{result.duplicate_files} duplicate "
        f"{_plural(result.duplicate_files, 'file')}, "
        f"{human_size(result.recoverable_bytes)} recoverable."
    )
    if not quiet:
        for group in result.groups:
            print()
            print(f"[{human_size(group.size)}] sha256:{group.digest[:12]}")
            print(
                f"  keep  {group.keep.path}  "
                f"(modified {format_mtime(group.keep.mtime_ns)})"
            )
            for record in group.duplicates:
                print(
                    f"  dupe  {record.path}  "
                    f"(modified {format_mtime(record.mtime_ns)})"
                )
    if result.hardlinks_skipped:
        print(
            f"Skipped {result.hardlinks_skipped} hardlinked "
            f"{_plural(result.hardlinks_skipped, 'path')}; "
            "moving one link would not free space."
        )
    if dry_run:
        print()
        print("Dry run. Nothing was changed. Use --quarantine to move these files.")


def cmd_scan(args: argparse.Namespace) -> int:
    roots = normalize_roots(args.paths)
    missing = [root for root in roots if not os.path.exists(root)]
    if missing:
        for root in missing:
            print(f"not found: {root}", file=sys.stderr)
        return 2

    state_dir = _resolve_state_dir(args.state_dir)
    if args.min_size is not None:
        min_size = args.min_size
    else:
        min_size = 0 if args.include_empty else 1
    if min_size < 0:
        print("error: --min-size cannot be negative", file=sys.stderr)
        return 2

    if not args.quiet and not args.json:
        print(
            f"Scanning {len(roots)} {_plural(len(roots), 'path')}...",
            file=sys.stderr,
        )

    try:
        result = scan(
            roots,
            keep=args.keep,
            min_size=min_size,
            excludes=args.exclude,
            state_dir=state_dir,
        )
    except ValueError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    for message in result.errors[:10]:
        print(f"warning: {message}", file=sys.stderr)
    if len(result.errors) > 10:
        print(f"warning: {len(result.errors) - 10} more warnings", file=sys.stderr)

    quarantine_result: Optional[Dict[str, Any]] = None
    if args.quarantine and result.groups:
        if not args.quiet and not args.json:
            print("Moving duplicate files to quarantine...", file=sys.stderr)

        def log(message: str) -> None:
            if not args.quiet and not args.json:
                print(message, file=sys.stderr)

        try:
            quarantine_result = quarantine_groups(
                state_dir, roots, args.keep, result.groups, log=log
            )
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 2

    if args.json:
        payload = _scan_payload(result, roots, quarantine_result)
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        _print_scan_report(result, dry_run=not args.quarantine, quiet=args.quiet)
        if quarantine_result:
            print()
            print(
                f"Moved {quarantine_result['moved']} "
                f"{_plural(quarantine_result['moved'], 'file')} "
                f"({human_size(quarantine_result['bytes'])}) to quarantine."
            )
            if quarantine_result["failed"]:
                print(
                    f"{quarantine_result['failed']} "
                    f"{_plural(quarantine_result['failed'], 'file')} "
                    "were skipped or failed; see the warnings above."
                )
            print(f"Run ID: {quarantine_result['run_id']}")
            undo_command = f"safedup undo {quarantine_result['run_id']}"
            if args.state_dir:
                undo_command += f' --state-dir "{state_dir}"'
            print(f"Undo with: {undo_command}")
        elif args.quarantine:
            print()
            print("Nothing was moved.")

    if args.fail_on_duplicates and result.groups:
        return 1
    if quarantine_result and quarantine_result["failed"]:
        return 1
    return 0


def cmd_undo(args: argparse.Namespace) -> int:
    state_dir = _resolve_state_dir(args.state_dir)
    if args.run_id:
        try:
            run_dir = get_run_dir(state_dir, args.run_id)
        except ValueError as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        if not os.path.isfile(os.path.join(run_dir, MANIFEST_NAME)):
            print(f"error: run not found: {args.run_id}", file=sys.stderr)
            return 2
    else:
        run_dir = find_latest_run(state_dir)
        if not run_dir:
            print("No quarantine runs found.", file=sys.stderr)
            return 2

    try:
        manifest = load_manifest(run_dir)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"error: cannot read manifest: {error}", file=sys.stderr)
        return 2

    log = None
    if not args.json:
        def log(message: str) -> None:
            print(message, file=sys.stderr)

    try:
        result = undo_run(run_dir, dry_run=args.dry_run, log=log)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print(
            f"Run {manifest.get('run_id')} from {manifest.get('created_at')} "
            f"({manifest.get('status')})."
        )
        if result["already_undone"]:
            print("This run is already undone. Nothing to do.")
        else:
            count = len(result["restored"])
            if args.dry_run:
                print(f"Would restore {count} {_plural(count, 'file')}.")
            else:
                print(f"Restored {count} {_plural(count, 'file')}.")
            for item in result["skipped"]:
                print(
                    f"skipped: {item['original']} ({item['reason']})"
                )
            for item in result["failed"]:
                print(
                    f"failed: {item.get('original') or '(unknown)'} "
                    f"({item['reason']})"
                )
            if args.dry_run:
                print()
                print("Dry run. Nothing was changed.")

    if result["failed"] or result["skipped"]:
        return 1
    return 0


def cmd_runs(args: argparse.Namespace) -> int:
    state_dir = _resolve_state_dir(args.state_dir)
    infos = list_runs(state_dir)
    if args.json:
        print(json.dumps(infos, indent=2, ensure_ascii=False))
        return 0
    if not infos:
        print("No quarantine runs found.")
        return 0
    for info in infos:
        if "error" in info:
            print(f"{info['run_id']}  ERROR  {info['error']}")
            continue
        roots = info.get("roots") or []
        root_text = roots[0] if roots else "(unknown)"
        if len(roots) > 1:
            root_text += f" (+{len(roots) - 1} more)"
        print(
            f"{info['run_id']}  {info['status']}  {info['created_at']}"
        )
        print(
            f"  moved {info['moved']}, restored {info['restored']}, "
            f"failed {info['failed']}, {human_size(info['bytes'])}"
        )
        print(f"  roots: {root_text}")
        print()
    return 0


def cmd_purge(args: argparse.Namespace) -> int:
    state_dir = _resolve_state_dir(args.state_dir)
    selectors = 0
    if args.run_id:
        selectors += 1
    if args.all:
        selectors += 1
    if args.older_than is not None:
        selectors += 1
    if selectors != 1:
        print(
            "error: choose exactly one of RUN_ID, --all, or --older-than",
            file=sys.stderr,
        )
        return 2

    run_dirs: List[str] = []
    if args.run_id:
        try:
            run_dir = get_run_dir(state_dir, args.run_id)
        except ValueError as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        if not os.path.isfile(os.path.join(run_dir, MANIFEST_NAME)):
            print(f"error: run not found: {args.run_id}", file=sys.stderr)
            return 2
        run_dirs.append(run_dir)
    else:
        infos = list_runs(state_dir)
        if args.all:
            candidates = []
            for info in infos:
                if "error" in info:
                    print(
                        f"warning: skipping unreadable run {info['run_id']}: "
                        f"{info['error']}",
                        file=sys.stderr,
                    )
                else:
                    candidates.append(info)
        else:
            cutoff = datetime.now(timezone.utc).timestamp() - int(args.older_than)
            candidates = []
            for info in infos:
                if "error" in info or not info.get("created_at"):
                    continue
                try:
                    created = parse_iso(str(info["created_at"])).timestamp()
                except ValueError:
                    continue
                if created <= cutoff:
                    candidates.append(info)
        for info in candidates:
            if info.get("status") == "in_progress":
                print(
                    f"warning: skipping {info['run_id']}: run is still in progress",
                    file=sys.stderr,
                )
                continue
            run_dirs.append(info["run_dir"])

    if not run_dirs:
        print("No quarantine runs selected.")
        return 0

    results: List[Dict[str, Any]] = []
    for run_dir in run_dirs:
        try:
            results.append(purge_run(run_dir, dry_run=not args.yes))
        except (OSError, ValueError) as error:
            print(f"error: {os.path.basename(run_dir)}: {error}", file=sys.stderr)
            results.append(
                {"run_id": os.path.basename(run_dir), "error": str(error)}
            )

    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for result in results:
            if "error" in result:
                print(f"{result['run_id']}: error: {result['error']}")
                continue
            action = "would permanently delete" if result["dry_run"] else "deleted"
            print(
                f"{result['run_id']}: {action} {result['deleted']} "
                f"{_plural(result['deleted'], 'file')} "
                f"({human_size(result['bytes'])})."
            )
            for item in result["failed"]:
                target = item.get("quarantine") or item.get("run_dir") or "(unknown)"
                print(f"  failed: {target}: {item['reason']}")
            for item in result["skipped"]:
                print(f"  kept: {item['quarantine']}: {item['reason']}")
        if not args.yes:
            print()
            print("Dry run. Re-run with --yes to delete permanently.")

    has_error = any("error" in result or result.get("failed") for result in results)
    return 1 if has_error else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    _configure_output()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return 1
    except Exception as error:
        if os.environ.get("SAFEDUP_DEBUG"):
            raise
        print(f"error: {error}", file=sys.stderr)
        return 2
