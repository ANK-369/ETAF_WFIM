#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Configuration Manager
Secure configuration with validation and tamper detection.

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
Classification: ETAF INTERNAL USE
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import List, Dict, Optional

from models import ComponentType


@dataclass
class ETAFWFIMConfig:
    """Production configuration for ETAF-WFIM."""

    # Paths
    baseline_file: str = "/opt/etaf-wfim/data/baseline.json"
    log_file: str = "/opt/etaf-wfim/logs/integrity.log"
    hmac_key_file: str = "/opt/etaf-wfim/.etaf_key"
    config_signature_file: str = "/opt/etaf-wfim/.config_sig"
    state_file: str = "/opt/etaf-wfim/data/state.json"
    alert_dir: str = "/opt/etaf-wfim/logs/alerts"

    # Verification settings
    check_interval_seconds: int = 300
    boot_verification: bool = True
    runtime_verification: bool = True
    on_demand_verification: bool = True

    # Tamper response
    tamper_response: str = "log"  # log | alert | lockdown | notify
    max_violations_before_lockdown: int = 3
    lockdown_command: Optional[str] = None
    notify_command: Optional[str] = None

    # Component definitions
    components: List[Dict] = field(default_factory=lambda: [
        {"name": "U-Boot", "path": "/dev/mmcblk0p1", "type": "bootloader"},
        {"name": "Kernel", "path": "/boot/vmlinuz", "type": "kernel"},
        {"name": "DeviceTree", "path": "/boot/dtbs", "type": "device_tree"},
        {"name": "RootFS", "path": "/", "type": "filesystem"},
        {"name": "RadioFirmware", "path": "/lib/firmware/radio.bin", "type": "radio_firmware"},
        {"name": "TargetingFPGA", "path": "/lib/firmware/targeting.bit", "type": "fpga_bitstream"},
        {"name": "SecureConfig", "path": "/etc/etaf/secure_config.bin", "type": "config"},
        {"name": "SecureElement", "path": "/dev/tpm0", "type": "secure_element"},
    ])

    # Security
    drop_privileges: bool = True
    target_user: str = "etaf-wfim"
    target_group: str = "etaf-wfim"

    # ETAF metadata
    base_name: str = "ETAF-WFIM"
    classification: str = "ETAF INTERNAL USE"
    operator_contact: str = "etaf-cdc@etaf.mil.et"
    maintenance_window_start: int = 2
    maintenance_window_end: int = 4

    @classmethod
    def from_file(cls, path: str) -> "ETAFWFIMConfig":
        config_path = Path(path)
        if not config_path.exists():
            raise FileNotFoundError(f"Configuration not found: {path}")

        with open(config_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        instance = cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})
        instance.validate()
        return instance

    def validate(self) -> None:
        if self.check_interval_seconds < 60:
            raise ValueError("Check interval must be at least 60 seconds")
        if self.max_violations_before_lockdown < 1:
            raise ValueError("Max violations must be at least 1")
        if self.tamper_response not in ("log", "alert", "lockdown", "notify"):
            raise ValueError("Invalid tamper response mode")

        Path(self.baseline_file).parent.mkdir(parents=True, exist_ok=True)
        Path(self.log_file).parent.mkdir(parents=True, exist_ok=True)
        Path(self.alert_dir).mkdir(parents=True, exist_ok=True)
        Path(self.state_file).parent.mkdir(parents=True, exist_ok=True)

    def to_file(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(asdict(self), f, indent=2)
