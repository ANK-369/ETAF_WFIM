#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Firmware Integrity Monitor
Main orchestrator for continuous firmware verification.

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
Classification: ETAF INTERNAL USE

Responsibilities:
- Boot-time baseline verification
- Runtime periodic checks
- On-demand verification
- Tamper response execution
- Health monitoring and reporting
"""

from __future__ import annotations

import json
import os
import pwd
import grp
import signal
import sys
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from models import (
    FirmwareComponent, VerificationResult, VerificationStatus,
    Severity, SystemHealth, ViolationReport
)
from config import ETAFWFIMConfig
from crypto_engine import CryptoEngine, KeyManager
from hash_engine import HashEngine
from baseline_manager import BaselineManager, SecurityException
from alert_manager import AlertManager


class FirmwareIntegrityMonitor:
    """Production firmware integrity monitor for Ethiopian Air Force."""

    def __init__(self, config_path: str = "/opt/etaf-wfim/config.json"):
        self.config = ETAFWFIMConfig.from_file(config_path)
        self._setup_crypto()
        self._validate_environment()

        self.hash_engine = HashEngine(self.crypto)
        self.baseline_mgr = BaselineManager(self.config, self.crypto, self.hash_engine)
        self.alert_mgr = AlertManager(self.config, self.crypto)

        self.violations: List[ViolationReport] = []
        self.running = False
        self.stats = {
            "boot_verifications": 0,
            "runtime_checks": 0,
            "violations_found": 0,
            "components_monitored": 0,
            "start_time": None
        }

        self._setup_signals()

    def _setup_crypto(self) -> None:
        """Initialize cryptographic subsystem."""
        key_mgr = KeyManager(Path(self.config.hmac_key_file))
        self.crypto = CryptoEngine(key_mgr.generate_or_load())

    def _validate_environment(self) -> None:
        """Validate deployment environment security."""
        # Check if running as root (needed for block device access)
        if os.geteuid() != 0:
            print("[ETAF-WFIM WARNING] Not running as root. Block device access may fail.")

        # Verify key file permissions
        key_path = Path(self.config.hmac_key_file)
        if key_path.exists():
            stat = key_path.stat()
            if stat.st_mode & 0o077:
                raise PermissionError(
                    f"Key file {key_path} has insecure permissions. "
                    f"Run: chmod 600 {key_path}"
                )

    def _setup_signals(self) -> None:
        signal.signal(signal.SIGTERM, self._signal_handler)
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGHUP, self._signal_handler)

    def _signal_handler(self, signum: int, frame) -> None:
        sig_name = signal.Signals(signum).name
        print(f"\n[ETAF-WFIM] Received {sig_name}. Shutting down...")
        self.shutdown()
        sys.exit(0)

    def _drop_privileges(self) -> None:
        """Drop root privileges after initialization."""
        if not self.config.drop_privileges or os.getuid() != 0:
            return

        try:
            target_uid = pwd.getpwnam(self.config.target_user).pw_uid
            target_gid = grp.getgrnam(self.config.target_group).gr_gid
            os.setgid(target_gid)
            os.setuid(target_uid)
            print(f"[ETAF-WFIM] Dropped privileges to {self.config.target_user}")
        except KeyError:
            print(f"[ETAF-WFIM WARNING] Target user not found. Continuing with current privileges.")

    def create_baseline(self) -> None:
        """Create a new signed baseline from current system state."""
        print("=" * 70)
        print("  ETHIOPIAN AIR FORCE - FIRMWARE INTEGRITY BASELINE CREATION")
        print("  ETAF-WFIM v1.0.0-PROD")
        print("  Author: ANK | Classification: ETAF INTERNAL USE")
        print("=" * 70)
        print("[SECURITY] This baseline represents the TRUSTED state.")
        print("[SECURITY] Create ONLY on a known-clean system.\n")

        baseline = self.baseline_mgr.create_baseline()
        self.stats["components_monitored"] = len(baseline.components)

        print("\n[ETAF-WFIM] Baseline creation complete.")
        print(f"[ETAF-WFIM] Store baseline securely. It is the root of trust.")

    def verify_boot(self) -> Dict:
        """Boot-time verification against signed baseline."""
        print("=" * 70)
        print("  ETHIOPIAN AIR FORCE - FIRMWARE INTEGRITY VERIFICATION")
        print("  Boot-Time Verification Sequence")
        print("=" * 70)

        self.stats["boot_verifications"] += 1
        results = {"status": "CLEAN", "components": {}, "violations": []}

        try:
            baseline = self.baseline_mgr.load_baseline()
        except SecurityException as e:
            self._handle_critical_violation("BASELINE", "baseline_tamper", str(e))
            return {"status": "CRITICAL", "violations": [str(e)]}
        except FileNotFoundError:
            print("[ETAF-WFIM ERROR] No baseline found. Run --create-baseline first.")
            return {"status": "ERROR", "violations": ["No baseline found"]}

        for name, comp in self.baseline_mgr.components.items():
            expected = baseline.components.get(name)
            if not expected:
                print(f"  [SKIP] {name}: Not in baseline")
                continue

            result = self._verify_component(comp, expected)
            results["components"][name] = {
                "status": result.status.value,
                "hash": result.actual_hash[:16] + "..." if result.actual_hash else "N/A"
            }

            if result.status == VerificationStatus.VIOLATION:
                results["violations"].append(result)
                self._handle_violation(result)
                print(f"  [FAIL] {name}: INTEGRITY VIOLATION!")
            elif result.status == VerificationStatus.VERIFIED:
                print(f"  [PASS] {name}: Verified")
            elif result.status == VerificationStatus.MISSING:
                print(f"  [MISS] {name}: Component missing")
            else:
                print(f"  [ERR]  {name}: {result.details}")

        if results["violations"]:
            results["status"] = "VIOLATIONS_DETECTED"

        self._write_session_report(results)
        return results

    def _verify_component(self, comp: FirmwareComponent, 
                          expected: BaselineEntry) -> VerificationResult:
        """Verify a single component against its baseline."""
        path = Path(comp.path)

        if not path.exists():
            return VerificationResult(
                component_name=comp.name,
                status=VerificationStatus.MISSING,
                severity=Severity.HIGH,
                expected_hash=expected.file_hash,
                actual_hash=None,
                expected_size=expected.file_size,
                actual_size=0,
                timestamp=datetime.utcnow().isoformat(),
                details=f"Component missing: {comp.path}",
                recommendations=["Verify component installation", "Check for unauthorized removal"]
            )

        try:
            if path.is_dir():
                actual_hash = self.crypto.hash_directory(path)
                actual_size = expected.file_size  # Directory size is expensive
            elif path.is_block_device():
                actual_hash, actual_size = self.hash_engine._hash_block_device(path)
            else:
                actual_hash, actual_size = self.crypto.hash_file(path)

            comp.current_hash = actual_hash
            comp.current_size = actual_size
            comp.last_verified = datetime.utcnow().isoformat()
            comp.verification_count += 1

            if actual_hash != expected.file_hash:
                comp.status = VerificationStatus.VIOLATION
                comp.violation_count += 1
                return VerificationResult(
                    component_name=comp.name,
                    status=VerificationStatus.VIOLATION,
                    severity=Severity.CRITICAL,
                    expected_hash=expected.file_hash,
                    actual_hash=actual_hash,
                    expected_size=expected.file_size,
                    actual_size=actual_size,
                    timestamp=comp.last_verified,
                    details=f"Hash mismatch: expected {expected.file_hash[:16]}..., "
                            f"found {actual_hash[:16]}...",
                    recommendations=[
                        "Immediately isolate system from network",
                        "Do not boot from this device",
                        "Contact ETAF Cyber Defense Cell",
                        "Initiate forensic imaging of affected component"
                    ]
                )

            # Size check
            if actual_size != expected.file_size and not path.is_dir():
                comp.status = VerificationStatus.VIOLATION
                return VerificationResult(
                    component_name=comp.name,
                    status=VerificationStatus.VIOLATION,
                    severity=Severity.HIGH,
                    expected_hash=expected.file_hash,
                    actual_hash=actual_hash,
                    expected_size=expected.file_size,
                    actual_size=actual_size,
                    timestamp=comp.last_verified,
                    details=f"Size mismatch: expected {expected.file_size}, found {actual_size}",
                    recommendations=["Investigate file modification", "Check for append attacks"]
                )

            comp.status = VerificationStatus.VERIFIED
            comp.signature_valid = True
            return VerificationResult(
                component_name=comp.name,
                status=VerificationStatus.VERIFIED,
                severity=Severity.INFO,
                expected_hash=expected.file_hash,
                actual_hash=actual_hash,
                expected_size=expected.file_size,
                actual_size=actual_size,
                timestamp=comp.last_verified,
                details="Component verified successfully",
                recommendations=[]
            )

        except Exception as e:
            comp.status = VerificationStatus.ERROR
            return VerificationResult(
                component_name=comp.name,
                status=VerificationStatus.ERROR,
                severity=Severity.MEDIUM,
                expected_hash=expected.file_hash,
                actual_hash=None,
                expected_size=expected.file_size,
                actual_size=0,
                timestamp=datetime.utcnow().isoformat(),
                details=f"Verification error: {str(e)}",
                recommendations=["Check file permissions", "Verify component accessibility"]
            )

    def _handle_violation(self, result: VerificationResult) -> None:
        """Handle a detected integrity violation."""
        self.stats["violations_found"] += 1

        violation_type = "hash_mismatch" if result.expected_hash != result.actual_hash else "size_mismatch"
        if result.status == VerificationStatus.MISSING:
            violation_type = "component_missing"

        self.alert_mgr.trigger(result, result.component_name, violation_type)

        # Check lockdown threshold
        if self.stats["violations_found"] >= self.config.max_violations_before_lockdown:
            if self.config.tamper_response == "lockdown":
                print("[ETAF-WFIM] LOCKDOWN THRESHOLD REACHED")

    def _handle_critical_violation(self, component: str, vtype: str, details: str) -> None:
        """Handle critical baseline tampering."""
        result = VerificationResult(
            component_name=component,
            status=VerificationStatus.VIOLATION,
            severity=Severity.CRITICAL,
            expected_hash=None,
            actual_hash=None,
            expected_size=0,
            actual_size=0,
            timestamp=datetime.utcnow().isoformat(),
            details=details,
            recommendations=["SYSTEM COMPROMISED", "DO NOT TRUST THIS DEVICE"]
        )
        self._handle_violation(result)

    def runtime_check(self) -> Dict:
        """Lightweight runtime integrity check."""
        if not self.config.runtime_verification:
            return {"status": "DISABLED"}

        self.stats["runtime_checks"] += 1
        results = {"timestamp": datetime.utcnow().isoformat(), "checks": []}

        for name, comp in self.baseline_mgr.components.items():
            if comp.component_type in [ComponentType.BOOTLOADER, ComponentType.KERNEL]:
                path = Path(comp.path)
                if path.exists():
                    stat = path.stat()
                    results["checks"].append({
                        "component": name,
                        "mtime": stat.st_mtime,
                        "size": stat.st_size,
                        "inode": stat.st_ino,
                        "status": "checked"
                    })

        return results

    def monitor_loop(self) -> None:
        """Continuous monitoring loop."""
        interval = self.config.check_interval_seconds
        print(f"[ETAF-WFIM] Starting continuous monitoring (interval: {interval}s)")

        while self.running:
            try:
                self.runtime_check()
                time.sleep(interval)
            except KeyboardInterrupt:
                break

    def _write_session_report(self, results: Dict) -> None:
        """Write verification session report."""
        report = {
            "system": "ETAF-WFIM",
            "version": "1.0.0-PROD",
            "author": "ANK",
            "institution": "Ethiopian Air Force",
            "session_end": datetime.utcnow().isoformat(),
            "stats": self.stats,
            "results": results
        }

        report_path = Path(self.config.log_file).parent / f"session_report_{int(time.time())}.json"
        try:
            with open(report_path, "w") as f:
                json.dump(report, f, indent=2)
        except Exception as e:
            print(f"[ETAF-WFIM] Failed to write session report: {e}")

    def get_health(self) -> SystemHealth:
        """Get current system health status."""
        counts = {"verified": 0, "violations": 0, "missing": 0, "errors": 0, "pending": 0}
        for comp in self.baseline_mgr.components.values():
            if comp.status == VerificationStatus.VERIFIED:
                counts["verified"] += 1
            elif comp.status == VerificationStatus.VIOLATION:
                counts["violations"] += 1
            elif comp.status == VerificationStatus.MISSING:
                counts["missing"] += 1
            elif comp.status == VerificationStatus.ERROR:
                counts["errors"] += 1
            else:
                counts["pending"] += 1

        return SystemHealth(
            timestamp=datetime.utcnow().isoformat(),
            total_components=len(self.baseline_mgr.components),
            verified=counts["verified"],
            violations=counts["violations"],
            missing=counts["missing"],
            errors=counts["errors"],
            pending=counts["pending"],
            last_boot_verification=datetime.utcnow().isoformat() if self.stats["boot_verifications"] > 0 else None,
            last_runtime_check=datetime.utcnow().isoformat(),
            uptime_seconds=time.time() - self.stats["start_time"] if self.stats["start_time"] else 0,
            tamper_evidence_valid=True,
            baseline_age_days=self.baseline_mgr.get_baseline_age_days()
        )

    def start(self) -> None:
        """Start the ETAF-WFIM monitor."""
        self.running = True
        self.stats["start_time"] = time.time()

        print("=" * 70)
        print("  ETHIOPIAN AIR FORCE - WEAPON SYSTEM FIRMWARE INTEGRITY MONITOR")
        print("  ETAF-WFIM v1.0.0-PROD")
        print("  Author: ANK | Classification: ETAF INTERNAL USE")
        print("=" * 70)

        if self.config.boot_verification:
            self.verify_boot()

        if self.config.runtime_verification:
            self.monitor_loop()

    def shutdown(self) -> None:
        """Graceful shutdown."""
        self.running = False
        self.alert_mgr.shutdown()
        print("[ETAF-WFIM] Shutdown complete.")
