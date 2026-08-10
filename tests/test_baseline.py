#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Baseline Manager Unit Tests

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
"""

import sys
import unittest
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from config import ETAFWFIMConfig
from crypto_engine import CryptoEngine
from hash_engine import HashEngine
from baseline_manager import BaselineManager


class TestBaselineManager(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.config = ETAFWFIMConfig(
            baseline_file=f"{self.temp_dir}/baseline.json",
            log_file=f"{self.temp_dir}/integrity.log",
            hmac_key_file=f"{self.temp_dir}/.key",
            config_signature_file=f"{self.temp_dir}/.sig",
            state_file=f"{self.temp_dir}/state.json",
            alert_dir=f"{self.temp_dir}/alerts",
            check_interval_seconds=300,
            boot_verification=True,
            runtime_verification=True,
            on_demand_verification=True,
            tamper_response="log",
            max_violations_before_lockdown=3,
            components=[
                {"name": "TestFile", "path": f"{self.temp_dir}/test.txt", "type": "config"}
            ],
            drop_privileges=False,
            target_user="root",
            target_group="root"
        )

        # Create test file
        Path(f"{self.temp_dir}/test.txt").write_text("ETAF test content")

        self.crypto = CryptoEngine(b"\x00" * 32)
        self.hash_engine = HashEngine(self.crypto)
        self.mgr = BaselineManager(self.config, self.crypto, self.hash_engine)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_create_baseline(self):
        baseline = self.mgr.create_baseline()
        self.assertIn("TestFile", baseline.components)
        self.assertTrue(baseline.signature)
        self.assertTrue(Path(self.config.baseline_file).exists())

    def test_load_and_verify_baseline(self):
        self.mgr.create_baseline()
        loaded = self.mgr.load_baseline()
        self.assertEqual(loaded.version, "1.0.0-PROD")
        self.assertTrue(self.crypto.verify_baseline(loaded))

    def test_tampered_baseline_detection(self):
        self.mgr.create_baseline()

        # Tamper with baseline
        data = json.loads(Path(self.config.baseline_file).read_text())
        data["components"]["TestFile"]["file_hash"] = "tampered"
        Path(self.config.baseline_file).write_text(json.dumps(data))

        from baseline_manager import SecurityException
        with self.assertRaises(SecurityException):
            self.mgr.load_baseline()


if __name__ == "__main__":
    import json
    unittest.main()
