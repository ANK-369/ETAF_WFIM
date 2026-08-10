#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Alert Manager
Handles integrity violation alerts with multi-channel output.

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
Classification: ETAF INTERNAL USE
"""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from models import ViolationReport, VerificationResult, Severity
from config import ETAFWFIMConfig
from crypto_engine import CryptoEngine


class AlertManager:
    """Production alert manager for ETAF-WFIM."""

    def __init__(self, config: ETAFWFIMConfig, crypto: CryptoEngine):
        self.config = config
        self.crypto = crypto
        self.alert_queue: queue.Queue[ViolationReport] = queue.Queue()
        self.violation_history: List[ViolationReport] = []
        self.suppression_cache: Dict[str, float] = {}
        self._running = True

        # Tamper-evident log
        self.log_path = Path(config.log_file)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        # Alert directory
        self.alert_dir = Path(config.alert_dir)
        self.alert_dir.mkdir(parents=True, exist_ok=True)

        # Start processor
        self._processor = threading.Thread(target=self._process_loop, daemon=True)
        self._processor.start()

    def trigger(self, result: VerificationResult, 
                component_name: str, violation_type: str) -> Optional[str]:
        """Trigger an alert for a verification violation."""
        now = time.time()
        cache_key = f"{component_name}:{violation_type}"

        # Suppression check
        if cache_key in self.suppression_cache:
            if now - self.suppression_cache[cache_key] < 300:  # 5 min suppression
                return None

        self.suppression_cache[cache_key] = now

        import hashlib
        import secrets
        vid = hashlib.sha256(
            f"{component_name}:{violation_type}:{now}:{secrets.token_hex(8)}".encode()
        ).hexdigest()[:16]

        report = ViolationReport(
            violation_id=vid,
            timestamp=datetime.utcnow().isoformat(),
            component=component_name,
            violation_type=violation_type,
            severity=result.severity.value,
            details=result.details,
            recommendations=result.recommendations,
            classification=self.config.classification
        )

        try:
            self.alert_queue.put_nowait(report)
            return vid
        except queue.Full:
            return None

    def _process_loop(self) -> None:
        """Background alert processing."""
        while self._running:
            try:
                report = self.alert_queue.get(timeout=1.0)
                self._write_alert(report)
                self._console_output(report)
                self.violation_history.append(report)
                self._execute_response(report)
            except queue.Empty:
                continue
            except Exception as e:
                print(f"[ETAF-WFIM ALERT ERROR] {e}")

    def _write_alert(self, report: ViolationReport) -> None:
        """Write alert to tamper-evident log and JSONL."""
        entry = {
            "timestamp": report.timestamp,
            "violation_id": report.violation_id,
            "component": report.component,
            "violation_type": report.violation_type,
            "severity": report.severity,
            "details": report.details,
            "recommendations": report.recommendations,
            "classification": report.classification
        }

        # Tamper-evident log
        hmac_val = self.crypto.sign_log_entry(entry)
        log_line = json.dumps({"hmac": hmac_val, "entry": entry}, separators=(",", ":"))

        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(log_line + "\n")

        # JSONL alert file
        alert_file = self.alert_dir / f"wfim_alerts_{datetime.utcnow().strftime('%Y%m%d')}.jsonl"
        with open(alert_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def _console_output(self, report: ViolationReport) -> None:
        """Output alert to console."""
        colors = {
            "CRITICAL": "\033[91m",
            "HIGH": "\033[93m",
            "MEDIUM": "\033[94m",
            "LOW": "\033[92m",
            "INFO": "\033[90m"
        }
        reset = "\033[0m"
        color = colors.get(report.severity, "")

        print(f"\n{color}[{report.severity}] ETAF-WFIM INTEGRITY VIOLATION{reset}")
        print(f"  Violation ID: {report.violation_id}")
        print(f"  Time: {report.timestamp}")
        print(f"  Component: {report.component}")
        print(f"  Type: {report.violation_type}")
        print(f"  Details: {report.details}")
        if report.recommendations:
            print(f"  Recommendations:")
            for rec in report.recommendations:
                print(f"    - {rec}")
        print("-" * 60)

    def _execute_response(self, report: ViolationReport) -> None:
        """Execute configured tamper response."""
        if self.config.tamper_response == "log":
            return

        if self.config.tamper_response == "alert":
            # Already logged and console output
            return

        if self.config.tamper_response == "notify" and self.config.notify_command:
            try:
                subprocess.run(
                    self.config.notify_command.split(),
                    input=json.dumps({
                        "component": report.component,
                        "severity": report.severity,
                        "details": report.details
                    }).encode(),
                    timeout=30, check=False
                )
            except Exception as e:
                print(f"[ETAF-WFIM] Notify command failed: {e}")

        if self.config.tamper_response == "lockdown" and self.config.lockdown_command:
            if report.severity in ["CRITICAL", "HIGH"]:
                print("=" * 60)
                print("[ETAF-WFIM LOCKDOWN] CRITICAL FIRMWARE VIOLATION")
                print(f"  Component: {report.component}")
                print(f"  Executing lockdown procedure...")
                print("=" * 60)
                try:
                    subprocess.run(
                        self.config.lockdown_command.split(),
                        timeout=60, check=False
                    )
                except Exception as e:
                    print(f"[ETAF-WFIM] Lockdown command failed: {e}")

    def get_stats(self) -> Dict:
        return {
            "violations_total": len(self.violation_history),
            "queue_size": self.alert_queue.qsize(),
            "suppression_cache_size": len(self.suppression_cache)
        }

    def shutdown(self) -> None:
        self._running = False
        self._processor.join(timeout=2.0)
