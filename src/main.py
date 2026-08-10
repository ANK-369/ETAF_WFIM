#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Entry Point
Command-line interface for the Ethiopian Air Force Weapon System Firmware Integrity Monitor.

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
Classification: ETAF INTERNAL USE

Usage:
    sudo python3 main.py --create-baseline
    sudo python3 main.py --verify-boot
    sudo python3 main.py --monitor
    sudo python3 main.py --health
    sudo python3 main.py --verify-logs
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from monitor import FirmwareIntegrityMonitor
from crypto_engine import KeyManager, CryptoEngine


def main() -> int:
    parser = argparse.ArgumentParser(
        description="ETAF Weapon System Firmware Integrity Monitor (ETAF-WFIM)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Create signed baseline (run on clean system)
  sudo python3 main.py --create-baseline

  # Verify at boot
  sudo python3 main.py --verify-boot

  # Start continuous monitoring
  sudo python3 main.py --monitor

  # Check system health
  sudo python3 main.py --health

  # Verify log integrity
  sudo python3 main.py --verify-logs
        """
    )

    parser.add_argument("--config", default="/opt/etaf-wfim/config.json",
                        help="Configuration file path")
    parser.add_argument("--create-baseline", action="store_true",
                        help="Create signed firmware baseline")
    parser.add_argument("--verify-boot", action="store_true",
                        help="Verify firmware at boot time")
    parser.add_argument("--monitor", action="store_true",
                        help="Start continuous monitoring")
    parser.add_argument("--health", action="store_true",
                        help="Show system health status")
    parser.add_argument("--verify-logs", action="store_true",
                        help="Verify tamper-evident log integrity")
    parser.add_argument("--version", action="store_true",
                        help="Show version information")

    args = parser.parse_args()

    if args.version:
        print("ETAF-WFIM v1.0.0-PROD")
        print("Ethiopian Air Force Weapon System Firmware Integrity Monitor")
        print("Author: ANK")
        print("Classification: ETAF INTERNAL USE")
        return 0

    if args.verify_logs:
        return _verify_logs(args.config)

    try:
        monitor = FirmwareIntegrityMonitor(args.config)

        if args.create_baseline:
            monitor.create_baseline()
            return 0

        if args.verify_boot:
            results = monitor.verify_boot()
            return 0 if results["status"] == "CLEAN" else 1

        if args.health:
            health = monitor.get_health()
            print(json.dumps(health.__dict__, indent=2, default=str))
            return 0

        if args.monitor or True:
            monitor.start()
            return 0

    except KeyboardInterrupt:
        print("\n[ETAF-WFIM] Interrupted by user.")
        return 0
    except Exception as e:
        print(f"[ETAF-WFIM FATAL] {e}")
        return 1


def _verify_logs(config_path: str) -> int:
    """Verify tamper-evident log chain."""
    try:
        from config import ETAFWFIMConfig
        config = ETAFWFIMConfig.from_file(config_path)
        key_mgr = KeyManager(Path(config.hmac_key_file))
        key = key_mgr.generate_or_load()
        crypto = CryptoEngine(key)

        log_path = Path(config.log_file)
        if not log_path.exists():
            print(f"[ETAF-WFIM] No log file found: {log_path}")
            return 0

        valid, violations = crypto.verify_log_chain(log_path)

        if valid:
            print("[ETAF-WFIM] Log chain integrity: VALID")
            return 0
        else:
            print("[ETAF-WFIM] Log chain integrity: INVALID")
            for v in violations:
                print(f"  - {v}")
            return 1
    except Exception as e:
        print(f"[ETAF-WFIM ERROR] Log verification failed: {e}")
        return 1


if __name__ == "__main__":
    import json
    sys.exit(main())
