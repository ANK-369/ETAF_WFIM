#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Cryptographic Engine Unit Tests

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
"""

import sys
import unittest
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from crypto_engine import CryptoEngine, KeyManager
from models import SignedBaseline, BaselineEntry


class TestCryptoEngine(unittest.TestCase):
    def setUp(self):
        self.key = b"\x00" * 32
        self.crypto = CryptoEngine(self.key)

    def test_hash_bytes(self):
        data = b"test data"
        h = self.crypto.hash_bytes(data)
        self.assertEqual(len(h), 64)  # SHA-256 hex
        self.assertNotEqual(h, self.crypto.hash_bytes(b"different"))

    def test_baseline_sign_and_verify(self):
        baseline = SignedBaseline(
            version="1.0.0",
            created="2024-01-01T00:00:00",
            created_by="ANK",
            etaf_project="ETAF-CYBER-002",
            components={
                "test": BaselineEntry(
                    name="test", hash_algorithm="sha256",
                    file_hash="abc123", file_size=1024,
                    permissions=0o644, inode=12345, mtime=0.0,
                    component_type="kernel", path="/boot/test",
                    hash_timestamp="2024-01-01T00:00:00"
                )
            },
            signature="",
            hash_algorithm="sha256",
            signature_algorithm="hmac-sha256"
        )

        baseline.signature = self.crypto.sign_baseline(baseline)
        self.assertTrue(self.crypto.verify_baseline(baseline))

        # Tamper
        baseline.components["test"].file_hash = "tampered"
        self.assertFalse(self.crypto.verify_baseline(baseline))

    def test_log_chain(self):
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as f:
            temp_path = Path(f.name)

        entry = {"test": "data"}
        hmac1 = self.crypto.sign_log_entry(entry)

        with open(temp_path, "w") as f:
            f.write(f'{{"hmac": "{hmac1}", "entry": {{"test": "data"}}}}\n')

        valid, violations = self.crypto.verify_log_chain(temp_path)
        self.assertTrue(valid)
        self.assertEqual(len(violations), 0)

        temp_path.unlink()


class TestKeyManager(unittest.TestCase):
    def setUp(self):
        self.temp_file = tempfile.NamedTemporaryFile(delete=False)
        self.temp_file.close()
        self.manager = KeyManager(Path(self.temp_file.name))

    def tearDown(self):
        Path(self.temp_file.name).unlink(missing_ok=True)

    def test_generate_and_load(self):
        key1 = self.manager.generate_or_load()
        self.assertEqual(len(key1), 32)

        key2 = self.manager.generate_or_load()
        self.assertEqual(key1, key2)

    def test_permissions_check(self):
        key = self.manager.generate_or_load()
        stat = Path(self.temp_file.name).stat()
        self.assertEqual(stat.st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
