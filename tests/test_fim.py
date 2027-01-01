import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ingestor


class TestFimBaselineReuse(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.root = self.tmpdir.name
        self.watched_dir = os.path.join(self.root, "www")
        self.crit_dir = os.path.join(self.root, "etc")
        os.makedirs(self.watched_dir, exist_ok=True)
        os.makedirs(self.crit_dir, exist_ok=True)

        self.crit_file = os.path.join(self.crit_dir, "passwd")
        with open(self.crit_file, "wb") as f:
            f.write(b"root:x:0:0:root:/root:/bin/bash\n")

        self.conf_file = os.path.join(self.watched_dir, "app.conf")
        with open(self.conf_file, "wb") as f:
            f.write(b"server_name example.com;\n")

        self.baseline_file = os.path.join(self.root, "fim_baseline.json")

        self.patchers = [
            mock.patch.object(ingestor, "CRITICAL_SYSTEM_FILES", [self.crit_file]),
            mock.patch.object(ingestor, "WATCHED_DIRECTORIES", [self.watched_dir]),
            mock.patch.object(ingestor, "FIM_BASELINE_FILE", self.baseline_file),
            mock.patch.object(ingestor, "fim_baseline", {}),
            mock.patch.object(ingestor, "is_trusted_admin_active", return_value=(False, "")),
            mock.patch.object(ingestor, "bulk_index_docs"),
            mock.patch.object(ingestor.dispatcher, "emergency_lockdown"),
        ]
        for p in self.patchers:
            p.start()

    def tearDown(self):
        for p in reversed(self.patchers):
            p.stop()
        self.tmpdir.cleanup()

    def _expected_sha256(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def test_unchanged_second_scan_skips_hashing(self):
        """Regression test: unchanged files must not be opened for hashing on baseline-backed scans."""
        baseline = ingestor.take_fim_snapshot()
        self.assertIn(self.crit_file, baseline)
        self.assertIn(self.conf_file, baseline)
        for path in (self.crit_file, self.conf_file):
            st = os.stat(path)
            self.assertEqual(baseline[path]["mtime"], st.st_mtime)
            self.assertEqual(baseline[path]["size"], st.st_size)
            self.assertEqual(baseline[path]["inode"], st.st_ino)
            self.assertTrue(baseline[path]["sha256"])

        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            second = ingestor.take_fim_snapshot(baseline=baseline)
            self.assertEqual(mock_hash.call_count, 0)
            self.assertEqual(second, baseline)

        # Also verify through fim_scan_once()
        ingestor.fim_baseline = dict(baseline)
        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            ingestor.fim_scan_once()
            self.assertEqual(mock_hash.call_count, 0)
            ingestor.bulk_index_docs.assert_not_called()

    def test_detects_modified_content_watched_and_critical(self):
        ingestor.fim_baseline = ingestor.take_fim_snapshot()
        old_conf_hash = ingestor.fim_baseline[self.conf_file]["sha256"]
        old_crit_hash = ingestor.fim_baseline[self.crit_file]["sha256"]

        new_conf_data = b"server_name evil.example.com;\n"
        with open(self.conf_file, "wb") as f:
            f.write(new_conf_data)

        new_crit_data = b"root:x:0:0:root:/root:/bin/bash\nattacker:x:0:0::/root:/bin/sh\n"
        with open(self.crit_file, "wb") as f:
            f.write(new_crit_data)

        ingestor.fim_scan_once()

        self.assertEqual(ingestor.bulk_index_docs.call_count, 1)
        alerts, kwargs = ingestor.bulk_index_docs.call_args[0][0], ingestor.bulk_index_docs.call_args[1]
        self.assertEqual(kwargs.get("index_name"), ingestor.INTEGRITY_INDEX)
        by_path = {a["target_path"]: a for a in alerts}

        self.assertIn(self.conf_file, by_path)
        self.assertEqual(by_path[self.conf_file]["action"], "MODIFIED")
        self.assertEqual(by_path[self.conf_file]["severity"], "HIGH")
        self.assertEqual(by_path[self.conf_file]["event_type"], "web_file_modified")
        self.assertEqual(by_path[self.conf_file]["hash_before"], old_conf_hash)
        self.assertEqual(by_path[self.conf_file]["hash_after"], self._expected_sha256(new_conf_data))

        self.assertIn(self.crit_file, by_path)
        self.assertEqual(by_path[self.crit_file]["action"], "MODIFIED")
        self.assertEqual(by_path[self.crit_file]["severity"], "CRITICAL")
        self.assertEqual(by_path[self.crit_file]["event_type"], "file_tampered")
        self.assertEqual(by_path[self.crit_file]["hash_before"], old_crit_hash)
        self.assertEqual(by_path[self.crit_file]["hash_after"], self._expected_sha256(new_crit_data))

    def test_detects_new_and_deleted_files(self):
        ingestor.fim_baseline = ingestor.take_fim_snapshot()
        old_conf_hash = ingestor.fim_baseline[self.conf_file]["sha256"]

        # Delete existing file and create a new monitored file
        os.remove(self.conf_file)
        new_file = os.path.join(self.watched_dir, "unexpected_probe.php")
        new_data = b"<?php echo 'fim-test-fixture'; ?>\n"
        with open(new_file, "wb") as f:
            f.write(new_data)

        ingestor.fim_scan_once()

        self.assertEqual(ingestor.bulk_index_docs.call_count, 1)
        alerts = ingestor.bulk_index_docs.call_args[0][0]
        by_path = {a["target_path"]: a for a in alerts}

        self.assertIn(self.conf_file, by_path)
        self.assertEqual(by_path[self.conf_file]["action"], "DELETED")
        self.assertEqual(by_path[self.conf_file]["severity"], "MEDIUM")
        self.assertEqual(by_path[self.conf_file]["event_type"], "web_file_deleted")
        self.assertEqual(by_path[self.conf_file]["hash_before"], old_conf_hash)
        self.assertEqual(by_path[self.conf_file]["hash_after"], "")
        self.assertNotIn(self.conf_file, ingestor.fim_baseline)

        self.assertIn(new_file, by_path)
        self.assertEqual(by_path[new_file]["action"], "CREATED")
        self.assertEqual(by_path[new_file]["severity"], "HIGH")
        self.assertEqual(by_path[new_file]["event_type"], "code_file_created")
        self.assertEqual(by_path[new_file]["hash_before"], "")
        self.assertEqual(by_path[new_file]["hash_after"], self._expected_sha256(new_data))
        self.assertIn(new_file, ingestor.fim_baseline)

    def test_detects_atomic_replacement_with_preserved_mtime_and_size(self):
        """Atomic rename with identical mtime and size but new inode must trigger rehash and alert."""
        ingestor.fim_baseline = ingestor.take_fim_snapshot()
        orig_stat = os.stat(self.conf_file)
        old_hash = ingestor.fim_baseline[self.conf_file]["sha256"]

        # Create replacement with identical byte length and preserved mtime/atime
        replacement_data = b"server_name xxxxxxx.com;\n"
        self.assertEqual(len(replacement_data), orig_stat.st_size)

        tmp_replacement = os.path.join(self.watched_dir, ".tmp_replace")
        with open(tmp_replacement, "wb") as f:
            f.write(replacement_data)
        os.utime(tmp_replacement, ns=(orig_stat.st_atime_ns, orig_stat.st_mtime_ns))
        os.replace(tmp_replacement, self.conf_file)

        new_stat = os.stat(self.conf_file)
        self.assertEqual(new_stat.st_mtime, orig_stat.st_mtime)
        self.assertEqual(new_stat.st_size, orig_stat.st_size)
        self.assertNotEqual(new_stat.st_ino, orig_stat.st_ino)

        ingestor.fim_scan_once()

        self.assertEqual(ingestor.bulk_index_docs.call_count, 1)
        alerts = ingestor.bulk_index_docs.call_args[0][0]
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["target_path"], self.conf_file)
        self.assertEqual(alert["action"], "MODIFIED")
        self.assertEqual(alert["hash_before"], old_hash)
        self.assertEqual(alert["hash_after"], self._expected_sha256(replacement_data))
        self.assertEqual(ingestor.fim_baseline[self.conf_file]["inode"], new_stat.st_ino)

    def test_touched_file_with_unchanged_content_hashes_once_and_emits_no_alert(self):
        ingestor.fim_baseline = ingestor.take_fim_snapshot()
        orig_stat = os.stat(self.conf_file)

        # Bump mtime without changing content
        new_mtime = orig_stat.st_mtime + 100
        os.utime(self.conf_file, (orig_stat.st_atime, new_mtime))
        updated_stat = os.stat(self.conf_file)
        self.assertNotEqual(updated_stat.st_mtime, orig_stat.st_mtime)

        # First scan after touch: hashes only the touched file, updates baseline, no alert
        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            ingestor.fim_scan_once()
            self.assertEqual(mock_hash.call_count, 1)
            mock_hash.assert_called_once_with(self.conf_file)

        ingestor.bulk_index_docs.assert_not_called()
        self.assertEqual(ingestor.fim_baseline[self.conf_file]["mtime"], updated_stat.st_mtime)
        self.assertEqual(ingestor.fim_baseline[self.conf_file]["inode"], updated_stat.st_ino)

        # Second scan: skips hashing completely
        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            ingestor.fim_scan_once()
            self.assertEqual(mock_hash.call_count, 0)

    def test_legacy_baseline_missing_inode_migrates_and_then_skips_hashing(self):
        initial = ingestor.take_fim_snapshot()
        # Strip "inode" to simulate a legacy fim_baseline.json
        legacy = {
            path: {"mtime": info["mtime"], "size": info["size"], "sha256": info["sha256"]}
            for path, info in initial.items()
        }
        ingestor.fim_baseline = legacy

        # First scan must hash every legacy entry to verify integrity and populate inode
        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            ingestor.fim_scan_once()
            self.assertEqual(mock_hash.call_count, len(legacy))

        ingestor.bulk_index_docs.assert_not_called()
        for path in legacy:
            self.assertEqual(ingestor.fim_baseline[path]["inode"], os.stat(path).st_ino)

        # Subsequent scan must skip hashing completely
        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            ingestor.fim_scan_once()
            self.assertEqual(mock_hash.call_count, 0)

    def test_load_or_init_fim_baseline_performs_full_hash_when_missing(self):
        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            ingestor.load_or_init_fim_baseline()
            self.assertEqual(mock_hash.call_count, 2)

        self.assertTrue(os.path.exists(self.baseline_file))
        with open(self.baseline_file, "r", encoding="utf-8") as f:
            saved = json.load(f)
        self.assertEqual(set(saved.keys()), {self.crit_file, self.conf_file})
        for path in saved:
            self.assertIn("inode", saved[path])

    def test_rebaseline_fim_endpoint_performs_full_hash_scan(self):
        ingestor.fim_baseline = ingestor.take_fim_snapshot()

        # Construct a minimal ThreatApiHandler instance without binding a socket
        handler = object.__new__(ingestor.ThreatApiHandler)
        handler.path = "/rebaseline-fim"
        handler.headers = {"Content-Length": "2"}
        handler.rfile = io.BytesIO(b"{}")
        sent = {}
        handler._is_authorized = lambda: True
        handler._send_json = lambda status, data: sent.update({"status": status, "data": data})

        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            handler.do_POST()
            self.assertEqual(mock_hash.call_count, 2)

        self.assertEqual(sent["status"], 200)
        self.assertTrue(sent["data"]["success"])
        self.assertEqual(sent["data"]["watched_files_count"], 2)
        self.assertTrue(os.path.exists(self.baseline_file))

    def test_fim_lock_not_held_during_take_fim_snapshot(self):
        ingestor.fim_baseline = ingestor.take_fim_snapshot()
        lock_states = []
        orig_snapshot = ingestor.take_fim_snapshot

        def check_lock_snapshot(baseline=None):
            acquired = ingestor.fim_lock.acquire(blocking=False)
            lock_states.append(acquired)
            if acquired:
                ingestor.fim_lock.release()
            return orig_snapshot(baseline=baseline)

        with mock.patch.object(ingestor, "take_fim_snapshot", side_effect=check_lock_snapshot):
            ingestor.fim_scan_once()

        self.assertEqual(lock_states, [True])

    def test_preserves_excluded_dirs_and_size_limit(self):
        # Excluded directory should be skipped
        git_dir = os.path.join(self.watched_dir, ".git")
        os.makedirs(git_dir, exist_ok=True)
        excluded_file = os.path.join(git_dir, "ignored.conf")
        with open(excluded_file, "wb") as f:
            f.write(b"ignored")

        # File >= 20 MiB should be recorded with empty sha256 without hashing
        large_file = os.path.join(self.watched_dir, "huge.conf")
        with open(large_file, "wb") as f:
            f.truncate(20 * 1024 * 1024)

        with mock.patch.object(ingestor, "compute_sha256", wraps=ingestor.compute_sha256) as mock_hash:
            snap = ingestor.take_fim_snapshot()
            hashed_paths = [call.args[0] for call in mock_hash.call_args_list]

        self.assertNotIn(excluded_file, snap)
        self.assertIn(large_file, snap)
        self.assertEqual(snap[large_file]["sha256"], "")
        self.assertIn("inode", snap[large_file])
        self.assertNotIn(large_file, hashed_paths)


if __name__ == "__main__":
    unittest.main()
