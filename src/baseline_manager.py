#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Baseline Manager
Creates, stores, and manages signed firmware baselines.

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
Classification: ETAF INTERNAL USE
"""

from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from models import (
    FirmwareComponent, BaselineEntry, SignedBaseline, 
    VerificationStatus, ComponentType
)
from config import ETAFWFIMConfig
from crypto_engine import CryptoEngine
from hash_engine import HashEngine


class BaselineManager:
    """Manages the creation and verification of signed firmware baselines."""

    def __init__(self, config: ETAFWFIMConfig, crypto: CryptoEngine, hash_engine: HashEngine):
        self.config = config
        self.crypto = crypto
        self.hash_engine = hash_engine
        self.baseline_path = Path(config.baseline_file)
        self.components: Dict[str, FirmwareComponent] = {}
        self._init_components()

    def _init_components(self) -> None:
        """Initialize component definitions from configuration."""
        for comp_cfg in self.config.components:
            comp = FirmwareComponent(
                name=comp_cfg["name"],
                path=comp_cfg["path"],
                component_type=ComponentType(comp_cfg.get("type", "firmware")),
                first_seen=datetime.utcnow().isoformat()
            )
            self.components[comp.name] = comp

    def create_baseline(self) -> SignedBaseline:
        """Create a new signed baseline from current system state."""
        print("[ETAF-WFIM] Creating firmware integrity baseline...")
        print("=" * 60)

        baseline = SignedBaseline(
            version="1.0.0-PROD",
            created=datetime.utcnow().isoformat(),
            created_by="ANK",
            etaf_project="ETAF-CYBER-002",
            components={},
            signature="",
            hash_algorithm=self.crypto.hash_algorithm,
            signature_algorithm="hmac-sha256"
        )

        for name, comp in self.components.items():
            path = Path(comp.path)

            if not path.exists():
                print(f"  [WARN] {name}: Path not found ({comp.path})")
                comp.status = VerificationStatus.MISSING
                continue

            try:
                entry = self.hash_engine.hash_component(
                    name=name,
                    path=comp.path,
                    component_type=comp.component_type
                )

                baseline.components[name] = entry

                comp.expected_hash = entry.file_hash
                comp.expected_size = entry.file_size
                comp.expected_permissions = entry.permissions
                comp.status = VerificationStatus.VERIFIED
                comp.signature_valid = True

                print(f"  [OK] {name:20} {entry.file_hash[:16]}... ({entry.file_size:,} bytes)")

            except Exception as e:
                comp.status = VerificationStatus.ERROR
                print(f"  [ERR] {name:20} {e}")

        # Sign the baseline
        baseline.signature = self.crypto.sign_baseline(baseline)

        # Save to disk
        self._save_baseline(baseline)

        print("=" * 60)
        print(f"[ETAF-WFIM] Baseline created: {len(baseline.components)} components")
        print(f"[ETAF-WFIM] Signed with HMAC-SHA256: {baseline.signature[:16]}...")
        print(f"[ETAF-WFIM] Saved to: {self.baseline_path}")

        return baseline

    def load_baseline(self) -> SignedBaseline:
        """Load and verify baseline from disk."""
        if not self.baseline_path.exists():
            raise FileNotFoundError(f"Baseline not found: {self.baseline_path}")

        with open(self.baseline_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        # Reconstruct baseline
        components = {}
        for name, entry_data in data.get("components", {}).items():
            components[name] = BaselineEntry(**entry_data)

        baseline = SignedBaseline(
            version=data["version"],
            created=data["created"],
            created_by=data["created_by"],
            etaf_project=data["etaf_project"],
            components=components,
            signature=data["signature"],
            hash_algorithm=data.get("hash_algorithm", "sha256"),
            signature_algorithm=data.get("signature_algorithm", "hmac-sha256")
        )

        # Verify signature
        if not self.crypto.verify_baseline(baseline):
            raise SecurityException(
                "BASELINE TAMPER DETECTED: Signature verification failed. "
                "DO NOT PROCEED. Contact ETAF Cyber Defense Cell immediately."
            )

        # Update component expectations
        for name, entry in baseline.components.items():
            if name in self.components:
                self.components[name].expected_hash = entry.file_hash
                self.components[name].expected_size = entry.file_size
                self.components[name].expected_permissions = entry.permissions

        print(f"[ETAF-WFIM] Baseline loaded and verified: {len(baseline.components)} components")
        return baseline

    def _save_baseline(self, baseline: SignedBaseline) -> None:
        """Save baseline to disk with secure permissions."""
        self.baseline_path.parent.mkdir(parents=True, exist_ok=True)

        data = {
            "version": baseline.version,
            "created": baseline.created,
            "created_by": baseline.created_by,
            "etaf_project": baseline.etaf_project,
            "components": {
                k: {
                    "name": v.name,
                    "hash_algorithm": v.hash_algorithm,
                    "file_hash": v.file_hash,
                    "file_size": v.file_size,
                    "permissions": v.permissions,
                    "inode": v.inode,
                    "mtime": v.mtime,
                    "component_type": v.component_type,
                    "path": v.path,
                    "hash_timestamp": v.hash_timestamp
                }
                for k, v in baseline.components.items()
            },
            "signature": baseline.signature,
            "hash_algorithm": baseline.hash_algorithm,
            "signature_algorithm": baseline.signature_algorithm
        }

        with open(self.baseline_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

        self.baseline_path.chmod(0o600)

    def get_baseline_age_days(self) -> float:
        """Get age of current baseline in days."""
        if not self.baseline_path.exists():
            return float("inf")

        mtime = self.baseline_path.stat().st_mtime
        return (time.time() - mtime) / 86400.0


class SecurityException(Exception):
    """Critical security exception requiring immediate attention."""
    pass
