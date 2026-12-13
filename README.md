# safedup

Finds duplicate files and moves them into a quarantine folder instead of deleting them. Scans are dry runs by default, and `safedup undo` puts the files back.

## What it does

- Walks one or more folders and groups files with identical content.
- Shows each group, the file it would keep, and how much space is recoverable.
- Moves duplicates to `~/.safedup/quarantine` only when you add `--quarantine`.
- Verifies files with SHA-256 before and after moving them.
- Writes a manifest for every run. `undo` checks the hashes again and refuses to overwrite anything.
- Skips hardlinks, symlinks, and (by default) empty files.

## Why

I kept running out of disk space and did not trust cleanup tools that delete files on the first run. safedup only reports by default. When you ask it to clean, it moves files instead of deleting them and keeps enough information to put them back. If a file changes between the scan and the move, safedup skips it.

## Requirements

Python 3.9 or newer. No third-party packages.

## Installation

Clone the repository and install it:

```powershell
git clone https://github.com/AliAF18/safedup.git
cd safedup
py -m pip install .
```

Or run it from the project folder without installing:

```powershell
py -m safedup --help
```

On Linux and macOS, use `python3` instead of `py` if needed.

## Usage

Start with a dry run. This does not change anything:

```text
> safedup scan C:\Users\you\Downloads
Scanned 5 files (750.0 KiB).
Found 1 duplicate group: 2 duplicate files, 500.0 KiB recoverable.

[250.0 KiB] sha256:4a6e2e8e7dfb
  keep  C:\Users\you\Downloads\video.mp4  (modified 2023-11-14 23:13:20)
  dupe  C:\Users\you\Downloads\video (1).mp4  (modified 2023-11-15 23:13:20)
  dupe  C:\Users\you\Downloads\copy\video.mp4  (modified 2023-11-16 23:13:20)

Dry run. Nothing was changed. Use --quarantine to move these files.
```

Move the duplicates to quarantine:

```text
> safedup scan C:\Users\you\Downloads --quarantine
...
Moved 2 files (500.0 KiB) to quarantine.
Run ID: 20261213-221806-116165-13a9
Undo with: safedup undo 20261213-221806-116165-13a9
```

Put them back:

```text
> safedup undo
restored: C:\Users\you\Downloads\video (1).mp4
restored: C:\Users\you\Downloads\copy\video.mp4
Run 20261213-221806-116165-13a9 from 2026-12-13T22:18:06Z (complete).
Restored 2 files.
```

Other useful commands:

```powershell
# Keep the newest file in each group instead of the oldest.
safedup scan D:\backup --keep newest

# Ignore small files and a folder you do not want to touch.
safedup scan D:\backup --min-size 10MB --exclude node_modules

# Use a different quarantine location.
safedup scan D:\photos --state-dir E:\safedup-state --quarantine
safedup undo --state-dir E:\safedup-state

# List runs and remove old quarantined files for good.
safedup runs
safedup purge --older-than 30d --yes

# Machine-readable output.
safedup scan . --json
```

The scan flags:

| Flag | Meaning |
| --- | --- |
| `--keep oldest` | Keep the oldest file in each group. This is the default. |
| `--keep newest` | Keep the most recently modified file. |
| `--keep first` | Keep the path that sorts first. |
| `--min-size 10MB` | Ignore files smaller than this. Sizes are binary, so 1 MB means 1 MiB. |
| `--include-empty` | Include zero-byte files. They are skipped by default. |
| `--exclude PATTERN` | Skip matching names or paths. Repeat the flag for more patterns. |
| `--quarantine` | Move duplicates. Without this flag, `scan` is read-only. |
| `--state-dir DIR` | Store quarantine runs somewhere else. |
| `--json` | Print a JSON object instead of the report. |
| `--fail-on-duplicates` | Exit with status 1 if duplicates were found. |

If you use `--state-dir`, pass the same flag to `undo`, `runs`, and `purge`. You can also set the `SAFEDUP_STATE_DIR` environment variable.

## How it decides

1. Files with different sizes cannot be duplicates.
2. Files with the same size are compared by a sample of their start and end. Small files are read whole.
3. Candidates get a full SHA-256 digest.
4. Before anything is moved, safedup checks the digest again, along with the file chosen as the keep copy. If either changed, nothing from that group is moved.

Files with more than one hardlink are skipped. Moving one link does not free space. Symlinks are never followed. Empty files are skipped unless you ask for them. The scanner also skips `.git`, `node_modules`, virtual environments, and common cache directories by default.

The default quarantine is `~/.safedup`. Each run has a manifest with the original path, size, digest, and timestamps. A duplicate is copied into the quarantine, verified, and only then removed from its original location.

## Safety

- `scan` never changes files.
- `--quarantine` moves files. It does not delete them.
- `undo` verifies the quarantined file and refuses to overwrite an existing path.
- `purge` is the only command that deletes data, and it requires `--yes`.
- A file that changes after the scan is left where it is.
- A run interrupted by a crash stays marked `in_progress`. `undo` can still restore files that were already moved. `purge` refuses the run until it is inspected.

## Limits

- Only exact byte-for-byte duplicates are found. Resized images, re-encoded videos, and similar files are not duplicates.
- The tool does not look inside archives.
- Hardlinks are skipped, so some duplicated paths show up as skipped instead of removable.
- Hashing large folders takes time. The first scan is usually the slowest.
- The tool has its own quarantine. It does not use the Windows Recycle Bin.
- The recoverable size is an estimate. Reflinks, sparse files, and filesystem compression can mean less space is actually freed.
- Network drives and file systems without stable file IDs may behave differently.
- Concurrent runs against the same state directory are not locked. Use separate state directories for parallel scans.

## Exit codes

- `0`: the command finished.
- `1`: duplicates were found with `--fail-on-duplicates`, or some files were skipped or failed during quarantine, undo, or purge.
- `2`: bad arguments, a missing path, or an unreadable run.

## Development

Run the tests with the standard library:

```powershell
py -m unittest discover -s tests -v
```

The symlink test is skipped on Windows when the account cannot create symlinks.

## License

MIT. See [LICENSE](LICENSE).
