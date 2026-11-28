"""Unit tests for bt_automation.sync_engine."""

from __future__ import annotations

import gzip
import hashlib
import logging
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from bt_automation.config import load_config
from bt_automation.sync_engine import (
    atomic_install_with_backup,
    extract_blocklist,
    merge_and_deduplicate_trackers,
    rollback_from_backup,
    sha256_file,
    single_instance_lock,
    sync_blocklist,
    validate_blocklist,
)


class TestSyncEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.logger = logging.getLogger("test-sync-engine")
        self.logger.handlers.clear()
        self.logger.addHandler(logging.NullHandler())

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _sample_p2p(self, count: int = 20) -> str:
        lines = ["# sample header"]
        for idx in range(count):
            lines.append(f"Rule {idx}:198.51.100.{idx}-198.51.100.{idx}")
        return "\n".join(lines) + "\n"

    def test_extract_and_validate_gzip_p2p(self) -> None:
        raw = self._sample_p2p(25).encode("utf-8")
        gz_path = self.root / "list.gz"
        out_path = self.root / "out.p2p"
        with gzip.open(gz_path, "wb") as handle:
            handle.write(raw)

        kind = extract_blocklist(gz_path, out_path, logger=self.logger)
        self.assertEqual(kind, "gzip")
        stats = validate_blocklist(out_path, min_rules=20)
        self.assertEqual(stats["valid_rules"], 25)
        self.assertEqual(stats["format"], "p2p")

    def test_extract_and_validate_zip_dat(self) -> None:
        dat_lines = [
            f"203.0.113.{i} - 203.0.113.{i} , 000 , Test Range {i}"
            for i in range(15)
        ]
        zip_path = self.root / "list.zip"
        out_path = self.root / "out.dat"
        with zipfile.ZipFile(zip_path, "w") as zf:
            zf.writestr("readme.md", "small note")
            zf.writestr("ipfilter.dat", "\n".join(dat_lines) + "\n")

        kind = extract_blocklist(zip_path, out_path, logger=self.logger)
        self.assertEqual(kind, "zip")
        stats = validate_blocklist(out_path, min_rules=10)
        self.assertEqual(stats["valid_rules"], 15)
        self.assertEqual(stats["format"], "dat")

    def test_validate_plain_text_ips_cidr_and_ranges(self) -> None:
        plain = self.root / "plain.txt"
        plain.write_text(
            "# plain text IP blocklist\n"
            "198.51.100.1\n"
            "198.51.100.0/24\n"
            "203.0.113.10-203.0.113.20\n"
            "2001:db8::/32\n"
            "2001:db8::1\n",
            encoding="utf-8",
        )
        stats = validate_blocklist(plain, min_rules=5)
        self.assertEqual(stats["valid_rules"], 5)
        self.assertEqual(stats["format"], "plain")

    def test_validate_rejects_html_binary_and_below_floor(self) -> None:
        html_file = self.root / "err.html"
        html_file.write_text("<!DOCTYPE html><html><body>502 Bad Gateway</body></html>", encoding="utf-8")
        with self.assertRaises(ValueError):
            validate_blocklist(html_file, min_rules=1)

        bin_file = self.root / "corrupt.bin"
        bin_file.write_bytes(b"\x00\x01\x02garbage")
        with self.assertRaises(ValueError):
            validate_blocklist(bin_file, min_rules=1)

        small_file = self.root / "small.p2p"
        small_file.write_text(self._sample_p2p(5), encoding="utf-8")
        with self.assertRaises(ValueError):
            validate_blocklist(small_file, min_rules=10)

    def test_atomic_install_backup_and_rollback(self) -> None:
        target = self.root / "live" / "bt_blocklists.p2p"
        v1 = self.root / "v1.p2p"
        v2 = self.root / "v2.p2p"
        v1.write_text(self._sample_p2p(10), encoding="utf-8")
        v2.write_text(self._sample_p2p(12), encoding="utf-8")

        atomic_install_with_backup(v1, target, logger=self.logger)
        self.assertEqual(sha256_file(target), sha256_file(v1))
        self.assertFalse(target.with_name("bt_blocklists.p2p.bak").exists())

        atomic_install_with_backup(v2, target, logger=self.logger)
        self.assertEqual(sha256_file(target), sha256_file(v2))
        self.assertEqual(sha256_file(target.with_name("bt_blocklists.p2p.bak")), sha256_file(v1))

        self.assertTrue(rollback_from_backup(target, logger=self.logger))
        self.assertEqual(sha256_file(target), sha256_file(v1))

    def test_merge_and_deduplicate_trackers(self) -> None:
        raw_a = """
        # comment
        udp://tracker.example.org:6969/announce
        https://tracker.example.com/announce
        not-a-tracker
        """
        raw_b = """
        UDP://tracker.example.org:6969/announce
        wss://tracker.ws.example/announce
        http://tracker.http.example:80/announce
        """
        merged = merge_and_deduplicate_trackers([raw_a, raw_b])
        self.assertEqual(
            merged,
            [
                "udp://tracker.example.org:6969/announce",
                "https://tracker.example.com/announce",
                "wss://tracker.ws.example/announce",
                "http://tracker.http.example:80/announce",
            ],
        )

    def test_single_instance_lock(self) -> None:
        lock_name = f"test-lock-{id(self)}.lock"
        with single_instance_lock(lock_name) as first:
            self.assertTrue(first)
            with single_instance_lock(lock_name) as second:
                self.assertFalse(second)

    def test_sync_blocklist_skips_when_etag_matches_and_downloads_on_change(self) -> None:
        target = self.root / "bt_blocklists.p2p"
        state_file = self.root / "state.json"
        log_file = self.root / "sync.log"
        cfg = load_config(
            self.root / "missing.env",
            overrides={
                "TARGET_PATH": str(target),
                "STATE_FILE": str(state_file),
                "LOG_FILE": str(log_file),
                "MIN_RULES": "10",
                "GITHUB_API_URL": "",
            },
        )
        payload = self._sample_p2p(15).encode("utf-8")
        gz_bytes = gzip.compress(payload)
        gz_sha = hashlib.sha256(gz_bytes).hexdigest()

        def fake_download(url: str, dest: Path, logger=None):
            dest.write_bytes(gz_bytes)
            return {
                "bytes": len(gz_bytes),
                "sha256": gz_sha,
                "etag": '"etag-v1"',
                "last_modified": "Fri, 27 Nov 2026 05:37:34 GMT",
                "content_length": str(len(gz_bytes)),
            }

        state = {}
        with (
            mock.patch(
                "bt_automation.sync_engine.fetch_upstream_head",
                return_value={
                    "status": 200,
                    "final_url": cfg.source_url,
                    "etag": '"etag-v1"',
                    "last_modified": "Fri, 27 Nov 2026 05:37:34 GMT",
                    "content_length": str(len(gz_bytes)),
                    "content_type": "application/octet-stream",
                },
            ),
            mock.patch("bt_automation.sync_engine.download_file", side_effect=fake_download) as dl_mock,
        ):
            res1 = sync_blocklist(cfg, state, self.logger)
            self.assertTrue(res1["changed"])
            self.assertEqual(dl_mock.call_count, 1)
            self.assertTrue(target.is_file())

            # Second call with identical ETag + target SHA must skip download
            res2 = sync_blocklist(cfg, state, self.logger)
            self.assertFalse(res2["changed"])
            self.assertTrue(res2["up_to_date"])
            self.assertEqual(dl_mock.call_count, 1)


if __name__ == "__main__":
    unittest.main()
