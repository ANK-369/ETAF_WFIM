#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Data Models
Type-safe structures for firmware integrity monitoring.

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
Classification: ETAF INTERNAL USE
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any


class ComponentType(Enum):
    BOOTLOADER = "bootloader"
    KERNEL = "kernel"
    DEVICE_TREE = "device_tree"
    FILESYSTEM = "filesystem"
    FIRMWARE = "firmware"
    CONFIG = "config"
    FPGA_BITSTREAM = "fpga_bitstream"
    RADIO_FIRMWARE = "radio_firmware"
    SECURE_ELEMENT = "secure_element"


class VerificationStatus(Enum):
    UNKNOWN = "unknown"
    VERIFIED = "verified"
    VIOLATION = "violation"
    MISSING = "missing"
    ERROR = "error"
    PENDING = "pending"


class Severity(Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class FirmwareComponent:
    """Represents a single firmware component under monitoring."""
    name: str
    path: str
    component_type: ComponentType
    expected_hash: Optional[str] = None
    expected_size: Optional[int] = None
    expected_permissions: Optional[int] = None
    current_hash: Optional[str] = None
    current_size: Optional[int] = None
    current_permissions: Optional[int] = None
    signature_valid: bool = False
    last_verified: Optional[str] = None
    status: VerificationStatus = VerificationStatus.UNKNOWN
    verification_count: int = 0
    violation_count: int = 0
    first_seen: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["component_type"] = self.component_type.value
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FirmwareComponent":
        data = data.copy()
        data["component_type"] = ComponentType(data.get("component_type", "firmware"))
        data["status"] = VerificationStatus(data.get("status", "unknown"))
        return cls(**data)


@dataclass
class BaselineEntry:
    """Signed baseline entry for a single component."""
    name: str
    hash_algorithm: str
    file_hash: str
    file_size: int
    permissions: int
    inode: int
    mtime: float
    component_type: str
    path: str
    hash_timestamp: str


@dataclass
class SignedBaseline:
    """Complete signed baseline for all monitored components."""
    version: str
    created: str
    created_by: str
    etaf_project: str
    components: Dict[str, BaselineEntry]
    signature: str
    hash_algorithm: str = "sha256"
    signature_algorithm: str = "hmac-sha256"


@dataclass
class VerificationResult:
    """Result of a single component verification."""
    component_name: str
    status: VerificationStatus
    severity: Severity
    expected_hash: Optional[str]
    actual_hash: Optional[str]
    expected_size: Optional[int]
    actual_size: Optional[int]
    timestamp: str
    details: str
    recommendations: List[str] = field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        return self.status == VerificationStatus.VERIFIED


@dataclass
class ViolationReport:
    """Structured violation report for incident response."""
    violation_id: str
    timestamp: str
    component: str
    violation_type: str
    severity: str
    details: str
    recommendations: List[str]
    classification: str = "ETAF INTERNAL USE"
    analyst_notes: str = ""


@dataclass
class SystemHealth:
    """Overall system health status."""
    timestamp: str
    total_components: int
    verified: int
    violations: int
    missing: int
    errors: int
    pending: int
    last_boot_verification: Optional[str]
    last_runtime_check: Optional[str]
    uptime_seconds: float
    tamper_evidence_valid: bool
    baseline_age_days: float
