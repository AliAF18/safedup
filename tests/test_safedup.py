import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from safedup.cli import main
from safedup.scanner import scan
from safedup.store import (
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
from safedup.util import human_size, parse_duration, parse_size


class SafedupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="safedup-test-")
        self.base = Path(self.tmp.name)
        self.root = self.base / "root"
        self.root.mkdir()
        self.state = self.base / "state"
        self.content = b"duplicate content\n"
        self.t1 = 1_600_000_000_000_000_000
        self.t2 = 1_610_000_000_000_000_000
        self.t3 = 1_620_000_000_000_000_000

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, relative, data=None, mtime=None):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.content if data is None else data)
        if mtime is not None:
            os.utime(path, ns=(mtime, mtime))
        return path

    def cli(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(list(args))
        return code, stdout.getvalue(), stderr.getvalue()

    def key(self, path):
        return os.path.normcase(os.path.abspath(str(path)))

    def make_dupes(self):
        first = self.write("a.txt", None, self.t1)
        second = self.write("sub/b.txt", None, self.t2)
        return first, second

    def quarantine(self, *extra):
        code, out, err = self.cli(
            "scan",
            str(self.root),
            "--quarantine",
            "--state-dir",
            str(self.state),
            *extra,
        )
        self.assertEqual(code, 0, err)
        run_dir = find_latest_run(str(self.state))
        self.assertIsNotNone(run_dir)
        return run_dir, out, err

    def test_scan_groups_identical_files(self):
        first, second = self.make_dupes()
        third = self.write("other/c.txt", None, self.t3)
        self.write("unique.txt", b"something else\n", self.t3)

        result = scan([str(self.root)], state_dir=str(self.state))

        self.assertEqual(len(result.groups), 1)
        group = result.groups[0]
        self.assertEqual(self.key(group.keep.path), self.key(first))
        self.assertEqual(
            {self.key(record.path) for record in group.duplicates},
            {self.key(second), self.key(third)},
        )
        self.assertEqual(result.files_scanned, 4)
        self.assertEqual(result.duplicate_files, 2)
        self.assertEqual(result.recoverable_bytes, 2 * len(self.content))

    def test_same_size_different_content_is_not_a_duplicate(self):
        self.write("a.bin", b"aaaa", self.t1)
        self.write("b.bin", b"bbbb", self.t2)

        result = scan([str(self.root)], state_dir=str(self.state))

        self.assertEqual(result.groups, [])

    def test_large_files_use_sample_then_full_hash(self):
        prefix = b"A" * (64 * 1024)
        suffix = b"C" * (64 * 1024)
        middle = b"B" * (172 * 1024)
        different = b"D" * (172 * 1024)
        first = self.write("first.bin", prefix + middle + suffix, self.t1)
        second = self.write("second.bin", prefix + middle + suffix, self.t2)
        self.write("different.bin", prefix + different + suffix, self.t1)

        result = scan([str(self.root)], state_dir=str(self.state))

        self.assertEqual(len(result.groups), 1)
        group = result.groups[0]
        self.assertEqual(group.size, len(prefix) + len(middle) + len(suffix))
        self.assertEqual(self.key(group.keep.path), self.key(first))
        self.assertEqual(
            [self.key(record.path) for record in group.duplicates],
            [self.key(second)],
        )

    def test_keep_policies(self):
        middle = self.write("a-mid.txt", None, self.t2)
        oldest = self.write("m-old.txt", None, self.t1)
        newest = self.write("z-new.txt", None, self.t3)

        oldest_result = scan([str(self.root)], keep="oldest", state_dir=str(self.state))
        newest_result = scan([str(self.root)], keep="newest", state_dir=str(self.state))
        first_result = scan([str(self.root)], keep="first", state_dir=str(self.state))

        self.assertEqual(self.key(oldest_result.groups[0].keep.path), self.key(oldest))
        self.assertEqual(self.key(newest_result.groups[0].keep.path), self.key(newest))
        self.assertEqual(self.key(first_result.groups[0].keep.path), self.key(middle))

    def test_dry_run_is_default(self):
        first, second = self.make_dupes()

        code, out, err = self.cli(
            "scan", str(self.root), "--state-dir", str(self.state)
        )

        self.assertEqual(code, 0)
        self.assertIn("Dry run", out)
        self.assertTrue(first.exists())
        self.assertTrue(second.exists())
        self.assertFalse(self.state.exists())

    def test_quarantine_and_undo(self):
        first, second = self.make_dupes()

        run_dir, out, err = self.quarantine()

        self.assertFalse(second.exists())
        self.assertTrue(first.exists())
        self.assertIn("Moved 1 file", out)
        self.assertIn("Undo with: safedup undo", out)
        manifest = load_manifest(run_dir)
        self.assertEqual(manifest["status"], "complete")
        self.assertEqual(manifest["keep_policy"], "oldest")
        moved = [entry for entry in manifest["files"] if entry["status"] == "moved"]
        self.assertEqual(len(moved), 1)
        qpath = Path(run_dir) / moved[0]["quarantine"]
        self.assertTrue(qpath.exists())

        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 0, err)
        self.assertIn("Restored 1 file", out)
        self.assertEqual(second.read_bytes(), self.content)
        self.assertEqual(second.stat().st_mtime_ns, self.t2)
        self.assertFalse(qpath.exists())
        self.assertEqual(load_manifest(run_dir)["status"], "undone")

    def test_undo_dry_run_keeps_quarantine(self):
        self.make_dupes()
        run_dir, _, _ = self.quarantine()
        manifest = load_manifest(run_dir)
        qpath = Path(run_dir) / manifest["files"][0]["quarantine"]

        code, out, err = self.cli(
            "undo", "--state-dir", str(self.state), "--dry-run"
        )

        self.assertEqual(code, 0, err)
        self.assertIn("Would restore 1 file", out)
        self.assertTrue(qpath.exists())
        self.assertFalse((self.root / "sub" / "b.txt").exists())
        self.assertEqual(load_manifest(run_dir)["status"], "complete")

    def test_undo_does_not_overwrite(self):
        self.make_dupes()
        run_dir, _, _ = self.quarantine()
        manifest = load_manifest(run_dir)
        qpath = Path(run_dir) / manifest["files"][0]["quarantine"]
        destination = self.root / "sub" / "b.txt"
        destination.write_bytes(b"replacement file\n")

        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 1)
        self.assertEqual(destination.read_bytes(), b"replacement file\n")
        self.assertTrue(qpath.exists())
        self.assertIn("destination already exists", out)

    def test_undo_rejects_corrupt_quarantine(self):
        self.make_dupes()
        run_dir, _, _ = self.quarantine()
        manifest = load_manifest(run_dir)
        qpath = Path(run_dir) / manifest["files"][0]["quarantine"]
        qpath.write_bytes(b"X" * len(self.content))

        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 1)
        self.assertFalse((self.root / "sub" / "b.txt").exists())
        self.assertTrue(qpath.exists())
        self.assertIn("content changed", out)

    def test_undo_skips_missing_quarantine_file(self):
        self.make_dupes()
        run_dir, _, _ = self.quarantine()
        manifest = load_manifest(run_dir)
        qpath = Path(run_dir) / manifest["files"][0]["quarantine"]
        qpath.unlink()

        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 1)
        self.assertFalse((self.root / "sub" / "b.txt").exists())
        self.assertIn("quarantine file is missing", out)

    def test_changed_file_is_not_moved(self):
        self.make_dupes()
        result = scan([str(self.root)], state_dir=str(self.state))
        self.assertEqual(result.duplicate_files, 1)
        changed = self.root / "sub" / "b.txt"
        changed.write_bytes(b"Y" * len(self.content))

        qres = quarantine_groups(
            str(self.state), [str(self.root)], "oldest", result.groups
        )

        self.assertIsNotNone(qres)
        self.assertEqual(qres["moved"], 0)
        self.assertEqual(qres["failed"], 1)
        self.assertEqual(changed.read_bytes(), b"Y" * len(self.content))
        self.assertTrue((self.root / "a.txt").exists())

    def test_changed_keep_file_prevents_moving_duplicates(self):
        first, second = self.make_dupes()
        result = scan([str(self.root)], state_dir=str(self.state))
        first.write_bytes(b"Z" * len(self.content))

        qres = quarantine_groups(
            str(self.state), [str(self.root)], "oldest", result.groups
        )

        self.assertEqual(qres["moved"], 0)
        self.assertEqual(qres["failed"], 1)
        self.assertTrue(first.exists())
        self.assertTrue(second.exists())
        run_dir = find_latest_run(str(self.state))
        manifest = load_manifest(run_dir)
        self.assertEqual(manifest["status"], "failed")
        self.assertIn("keep file", manifest["files"][0]["error"])

    def test_file_changed_during_move_is_kept(self):
        first, second = self.make_dupes()
        result = scan([str(self.root)], state_dir=str(self.state))
        real_copy2 = shutil.copy2

        def copy_and_modify(src, dst, *args, **kwargs):
            outcome = real_copy2(src, dst, *args, **kwargs)
            Path(src).write_bytes(b"changed during move\n")
            return outcome

        with mock.patch("safedup.store.shutil.copy2", side_effect=copy_and_modify):
            qres = quarantine_groups(
                str(self.state), [str(self.root)], "oldest", result.groups
            )

        self.assertEqual(qres["moved"], 0)
        self.assertEqual(qres["failed"], 1)
        self.assertTrue(second.exists())
        self.assertEqual(second.read_bytes(), b"changed during move\n")
        run_dir = find_latest_run(str(self.state))
        manifest = load_manifest(run_dir)
        self.assertEqual(manifest["status"], "failed")
        self.assertIn("changed before removal", manifest["files"][0]["error"])
        qpath = Path(run_dir) / manifest["files"][0]["quarantine"]
        self.assertTrue(qpath.exists())

    def test_undo_recovers_failed_quarantine_copy(self):
        first, second = self.make_dupes()
        result = scan([str(self.root)], state_dir=str(self.state))
        real_copy2 = shutil.copy2

        def copy_and_modify(src, dst, *args, **kwargs):
            outcome = real_copy2(src, dst, *args, **kwargs)
            Path(src).write_bytes(b"changed during move\n")
            return outcome

        with mock.patch("safedup.store.shutil.copy2", side_effect=copy_and_modify):
            qres = quarantine_groups(
                str(self.state), [str(self.root)], "oldest", result.groups
            )
        self.assertEqual(qres["moved"], 0)
        run_dir = find_latest_run(str(self.state))
        manifest = load_manifest(run_dir)
        qpath = Path(run_dir) / manifest["files"][0]["quarantine"]
        self.assertTrue(qpath.exists())

        second.unlink()
        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 0, err)
        self.assertTrue(second.exists())
        self.assertEqual(second.read_bytes(), self.content)
        self.assertFalse(qpath.exists())
        self.assertEqual(load_manifest(run_dir)["status"], "undone")

    def test_hardlinks_are_skipped(self):
        first = self.write("a.bin", None, self.t1)
        second = self.root / "b.bin"
        try:
            os.link(first, second)
        except OSError as error:
            self.skipTest(f"hardlinks are not available: {error}")
        if os.stat(first).st_nlink <= 1:
            self.skipTest("filesystem does not report hardlinks")

        result = scan([str(self.root)], state_dir=str(self.state))

        self.assertEqual(result.groups, [])
        self.assertGreaterEqual(result.hardlinks_skipped, 2)

        code, out, err = self.cli(
            "scan",
            str(self.root),
            "--quarantine",
            "--state-dir",
            str(self.state),
        )
        self.assertEqual(code, 0, err)
        self.assertTrue(first.exists())
        self.assertTrue(second.exists())
        self.assertIsNone(find_latest_run(str(self.state)))

    def test_symlinks_are_ignored(self):
        first = self.write("a.bin", None, self.t1)
        second = self.write("b.bin", None, self.t2)
        link = self.root / "link.bin"
        try:
            os.symlink(first, link)
        except OSError as error:
            self.skipTest(f"symlinks are not available: {error}")

        result = scan([str(self.root)], state_dir=str(self.state))

        self.assertEqual(len(result.groups), 1)
        group = result.groups[0]
        paths = {self.key(group.keep.path)} | {
            self.key(record.path) for record in group.duplicates
        }
        self.assertEqual(paths, {self.key(first), self.key(second)})

    def test_empty_files_excluded_by_default(self):
        self.write("a.txt", b"", self.t1)
        self.write("b.txt", b"", self.t2)

        default_result = scan([str(self.root)], state_dir=str(self.state))
        empty_result = scan([str(self.root)], min_size=0, state_dir=str(self.state))

        self.assertEqual(default_result.groups, [])
        self.assertEqual(len(empty_result.groups), 1)
        self.assertEqual(empty_result.duplicate_files, 1)

        code, out, err = self.cli(
            "scan",
            str(self.root),
            "--include-empty",
            "--state-dir",
            str(self.state),
        )
        self.assertEqual(code, 0, err)
        self.assertIn("Found 1 duplicate group", out)

    def test_min_size_filter(self):
        self.write("a.txt", b"12345", self.t1)
        self.write("b.txt", b"12345", self.t2)

        result = scan([str(self.root)], min_size=10, state_dir=str(self.state))
        self.assertEqual(result.groups, [])

        code, out, err = self.cli(
            "scan",
            str(self.root),
            "--min-size",
            "10",
            "--state-dir",
            str(self.state),
        )
        self.assertEqual(code, 0, err)
        self.assertIn("No duplicates found.", out)

    def test_exclude_patterns(self):
        first = self.write("a.txt", None, self.t1)
        skipped = self.write("skip/b.txt", None, self.t2)
        temporary = self.write("copy.tmp", None, self.t3)

        all_result = scan([str(self.root)], state_dir=str(self.state))
        no_skip = scan([str(self.root)], excludes=["skip"], state_dir=str(self.state))
        no_tmp = scan([str(self.root)], excludes=["*.tmp"], state_dir=str(self.state))
        no_files = scan(
            [str(self.root)],
            excludes=["skip", "*.tmp"],
            state_dir=str(self.state),
        )

        self.assertEqual(all_result.duplicate_files, 2)
        self.assertEqual(no_skip.duplicate_files, 1)
        self.assertEqual(no_tmp.duplicate_files, 1)
        self.assertEqual(no_files.groups, [])
        no_skip_paths = {
            self.key(record.path)
            for record in [no_skip.groups[0].keep] + no_skip.groups[0].duplicates
        }
        self.assertNotIn(self.key(skipped), no_skip_paths)
        no_tmp_paths = {
            self.key(record.path)
            for record in [no_tmp.groups[0].keep] + no_tmp.groups[0].duplicates
        }
        self.assertNotIn(self.key(temporary), no_tmp_paths)
        self.assertIn(self.key(first), no_skip_paths)

    def test_overlapping_roots_count_files_once(self):
        self.write("a.txt", None, self.t1)
        self.write("sub/b.txt", None, self.t2)

        result = scan(
            [str(self.root), str(self.root / "sub")],
            state_dir=str(self.state),
        )

        self.assertEqual(result.files_scanned, 2)
        self.assertEqual(result.duplicate_files, 1)

    def test_json_output(self):
        self.make_dupes()

        code, out, err = self.cli(
            "scan", str(self.root), "--json", "--state-dir", str(self.state)
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["summary"]["groups"], 1)
        self.assertEqual(len(payload["groups"][0]["duplicates"]), 1)
        self.assertEqual(payload["summary"]["files_scanned"], 2)
        self.assertIsNone(payload["quarantine"])

        code, out, err = self.cli(
            "scan",
            str(self.root),
            "--quarantine",
            "--json",
            "--state-dir",
            str(self.state),
        )
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertFalse(payload["dry_run"])
        self.assertEqual(payload["quarantine"]["moved"], 1)

    def test_fail_on_duplicates(self):
        _, second = self.make_dupes()

        code, out, err = self.cli(
            "scan",
            str(self.root),
            "--fail-on-duplicates",
            "--state-dir",
            str(self.state),
        )
        self.assertEqual(code, 1)

        second.unlink()
        code, out, err = self.cli(
            "scan",
            str(self.root),
            "--fail-on-duplicates",
            "--state-dir",
            str(self.state),
        )
        self.assertEqual(code, 0)

    def test_quiet_hides_paths(self):
        _, second = self.make_dupes()

        code, out, err = self.cli(
            "scan",
            str(self.root),
            "--quiet",
            "--state-dir",
            str(self.state),
        )

        self.assertEqual(code, 0)
        self.assertIn("Found 1 duplicate group", out)
        self.assertNotIn(str(second), out)
        self.assertNotIn("Scanning", err)

    def test_paths_with_spaces_and_unicode(self):
        first = self.write("a file \u00fc.txt", None, self.t1)
        second = self.write("copy/a file \u00fc.txt", None, self.t2)

        run_dir, out, err = self.quarantine()

        self.assertFalse(second.exists())
        self.assertTrue(first.exists())

        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 0, err)
        self.assertEqual(second.read_bytes(), self.content)

    def test_runs_listing(self):
        self.make_dupes()
        run_dir, _, _ = self.quarantine()

        code, out, err = self.cli("runs", "--state-dir", str(self.state), "--json")
        self.assertEqual(code, 0, err)
        infos = json.loads(out)
        self.assertEqual(len(infos), 1)
        self.assertEqual(infos[0]["status"], "complete")
        self.assertEqual(infos[0]["moved"], 1)

        code, out, err = self.cli("runs", "--state-dir", str(self.state))
        self.assertEqual(code, 0, err)
        self.assertIn(os.path.basename(run_dir), out)

    def test_runs_reports_corrupt_manifest(self):
        bad = self.state / "quarantine" / "20260101-000000-000000-dead"
        bad.mkdir(parents=True)
        (bad / MANIFEST_NAME).write_text("not json", encoding="utf-8")

        code, out, err = self.cli("runs", "--state-dir", str(self.state), "--json")

        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(len(data), 1)
        self.assertIn("error", data[0])

    def test_purge_requires_yes(self):
        first, second = self.make_dupes()
        run_dir, _, _ = self.quarantine()
        manifest = load_manifest(run_dir)
        qpath = Path(run_dir) / manifest["files"][0]["quarantine"]

        code, out, err = self.cli("purge", "--all", "--state-dir", str(self.state))
        self.assertEqual(code, 0)
        self.assertIn("would permanently delete 1 file", out)
        self.assertTrue(qpath.exists())
        self.assertTrue(Path(run_dir).exists())

        code, out, err = self.cli(
            "purge", "--all", "--yes", "--state-dir", str(self.state)
        )
        self.assertEqual(code, 0)
        self.assertIn("deleted 1 file", out)
        self.assertFalse(qpath.exists())
        self.assertFalse(Path(run_dir).exists())
        self.assertTrue(first.exists())
        self.assertFalse(second.exists())

    def test_purge_older_than_selects_finished_run(self):
        self.make_dupes()
        self.quarantine()

        code, out, err = self.cli(
            "purge",
            "--older-than",
            "0s",
            "--state-dir",
            str(self.state),
        )

        self.assertEqual(code, 0, err)
        self.assertIn("would permanently delete 1 file", out)

    def test_purge_requires_one_selector(self):
        code, out, err = self.cli("purge", "--state-dir", str(self.state))
        self.assertEqual(code, 2)
        self.assertIn("exactly one", err)

        code, out, err = self.cli(
            "purge",
            "--all",
            "--older-than",
            "0s",
            "--state-dir",
            str(self.state),
        )
        self.assertEqual(code, 2)
        self.assertIn("exactly one", err)

    def test_purge_refuses_in_progress_run(self):
        self.make_dupes()
        run_dir, _, _ = self.quarantine()
        manifest = load_manifest(run_dir)
        manifest["status"] = "in_progress"
        with open(Path(run_dir) / MANIFEST_NAME, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)

        code, out, err = self.cli(
            "purge",
            os.path.basename(run_dir),
            "--yes",
            "--state-dir",
            str(self.state),
        )

        self.assertEqual(code, 1)
        self.assertIn("still in progress", err)
        self.assertTrue(Path(run_dir).exists())

    def test_undo_uses_latest_run(self):
        _, second = self.make_dupes()
        first_run, _, _ = self.quarantine()

        second.write_bytes(self.content)
        os.utime(second, ns=(self.t2, self.t2))
        second_run, _, _ = self.quarantine()
        self.assertNotEqual(first_run, second_run)

        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 0, err)
        self.assertTrue(second.exists())
        self.assertEqual(load_manifest(first_run)["status"], "complete")
        self.assertEqual(load_manifest(second_run)["status"], "undone")

    def test_keep_policy_is_recorded(self):
        first = self.write("a.txt", None, self.t1)
        second = self.write("b.txt", None, self.t2)

        run_dir, _, _ = self.quarantine("--keep", "newest")

        manifest = load_manifest(run_dir)
        self.assertEqual(manifest["keep_policy"], "newest")
        self.assertFalse(first.exists())
        self.assertTrue(second.exists())

    def test_undo_refuses_corrupt_latest_manifest(self):
        self.make_dupes()
        first_run, _, _ = self.quarantine()
        newer = self.state / "quarantine" / "20990101-000000-000000-dead"
        newer.mkdir(parents=True)
        (newer / MANIFEST_NAME).write_text("not json", encoding="utf-8")

        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 2)
        self.assertIn("cannot read manifest", err)
        self.assertEqual(load_manifest(first_run)["status"], "complete")

    def test_missing_path(self):
        code, out, err = self.cli(
            "scan",
            str(self.base / "missing"),
            "--state-dir",
            str(self.state),
        )
        self.assertEqual(code, 2)
        self.assertIn("not found", err)

    def test_no_duplicates(self):
        self.write("a.txt", b"one\n")
        self.write("b.txt", b"two\n")

        code, out, err = self.cli(
            "scan", str(self.root), "--state-dir", str(self.state)
        )

        self.assertEqual(code, 0)
        self.assertIn("No duplicates found.", out)
        self.assertIsNone(find_latest_run(str(self.state)))

    def test_quarantine_directory_is_excluded_from_scan(self):
        state_inside = self.root / ".state"
        first = self.write("a.txt", None, self.t1)
        self.write("b.txt", None, self.t2)

        result = scan([str(self.root)], state_dir=str(state_inside))
        self.assertEqual(result.duplicate_files, 1)
        qres = quarantine_groups(
            str(state_inside), [str(self.root)], "oldest", result.groups
        )
        self.assertEqual(qres["moved"], 1)

        second_result = scan([str(self.root)], state_dir=str(state_inside))
        self.assertEqual(second_result.groups, [])
        self.assertEqual(second_result.files_scanned, 1)

    def test_run_id_path_traversal_is_rejected(self):
        with self.assertRaises(ValueError):
            get_run_dir(str(self.state), "../escape")
        with self.assertRaises(ValueError):
            get_run_dir(str(self.state), "..")

    def test_manifest_quarantine_traversal_is_rejected(self):
        _, second = self.make_dupes()
        run_dir, _, _ = self.quarantine()
        manifest = load_manifest(run_dir)
        outside = self.base / "outside.txt"
        outside.write_bytes(self.content)
        manifest["files"][0]["quarantine"] = "../../outside.txt"
        with open(Path(run_dir) / MANIFEST_NAME, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle)

        code, out, err = self.cli("undo", "--state-dir", str(self.state))

        self.assertEqual(code, 1)
        self.assertTrue(outside.exists())
        self.assertFalse(second.exists())
        self.assertIn("escapes", out)

    def test_parse_helpers(self):
        self.assertEqual(parse_size("1K"), 1024)
        self.assertEqual(parse_size("2 MiB"), 2 * 1024 * 1024)
        self.assertEqual(parse_size("0"), 0)
        for bad in ("nope", "1i", "1ki"):
            with self.assertRaises(ValueError):
                parse_size(bad)

        self.assertEqual(parse_duration("2h"), 7200)
        self.assertEqual(parse_duration("30d"), 30 * 86400)
        with self.assertRaises(ValueError):
            parse_duration("soon")

        self.assertEqual(human_size(0), "0 B")
        self.assertEqual(human_size(1024), "1.0 KiB")
        self.assertEqual(human_size(1536), "1.5 KiB")
        with self.assertRaises(ValueError):
            human_size(-1)

    def test_default_state_dir_from_environment(self):
        custom = self.base / "custom-state"
        with mock.patch.dict(os.environ, {"SAFEDUP_STATE_DIR": str(custom)}):
            self.assertEqual(default_state_dir(), os.path.abspath(str(custom)))


if __name__ == "__main__":
    unittest.main()
