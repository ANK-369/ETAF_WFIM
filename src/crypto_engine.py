#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Cryptographic Engine
Provides HMAC signing, baseline integrity, and tamper evidence.

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
Classification: ETAF INTERNAL USE

Security Model:
- HMAC-SHA256 for baseline signing
- SHA-256 for component hashing
- SHA-3-256 for future-proofing (optional)
- Chain-of-trust for verification logs
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Optional, Tuple, List

from models import SignedBaseline, BaselineEntry


class CryptoEngine:
    """Production cryptographic engine for ETAF-WFIM."""

    SUPPORTED_HASH_ALGORITHMS = ["sha256", "sha3_256", "sha512"]

    def __init__(self, key: bytes, hash_algorithm: str = "sha256"):
        if hash_algorithm not in self.SUPPORTED_HASH_ALGORITHMS:
            raise ValueError(f"Unsupported hash algorithm: {hash_algorithm}")

        self.key = key
        self.hash_algorithm = hash_algorithm
        self._last_chain_hash = b"\x00" * 32

    def hash_bytes(self, data: bytes) -> str:
        """Compute secure hash of byte data."""
        hasher = hashlib.new(self.hash_algorithm)
        hasher.update(data)
        return hasher.hexdigest()

    def hash_file(self, path: Path, chunk_size: int = 65536) -> Tuple[str, int]:
        """Compute hash and size of a file or block device."""
        hasher = hashlib.new(self.hash_algorithm)
        total_size = 0

        try:
            with open(path, "rb") as f:
                while chunk := f.read(chunk_size):
                    hasher.update(chunk)
                    total_size += len(chunk)
        except PermissionError:
            # Attempt elevated read for block devices
            import subprocess
            try:
                result = subprocess.run(
                    ["dd", f"if={path}", "bs=4M", "status=none"],
                    capture_output=True, check=True, timeout=300
                )
                hasher.update(result.stdout)
                total_size = len(result.stdout)
            except Exception as e:
                raise RuntimeError(f"Cannot read {path}: {e}")

        return hasher.hexdigest(), total_size

    def hash_directory(self, path: Path) -> str:
        """Compute Merkle-like hash of directory contents."""
        hasher = hashlib.new(self.hash_algorithm)

        for file_path in sorted(path.rglob("*")):
            if file_path.is_file():
                rel_path = str(file_path.relative_to(path))
                hasher.update(rel_path.encode("utf-8"))
                try:
                    with open(file_path, "rb") as f:
                        while chunk := f.read(65536):
                            hasher.update(chunk)
                except (PermissionError, OSError):
                    hasher.update(b"PERMISSION_DENIED")

        return hasher.hexdigest()

    def sign_baseline(self, baseline: SignedBaseline) -> str:
        """Create HMAC-SHA256 signature of baseline data."""
        # Remove existing signature for deterministic signing
        data_dict = {
            "version": baseline.version,
            "created": baseline.created,
            "created_by": baseline.created_by,
            "etaf_project": baseline.etaf_project,
            "components": {
                k: {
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
            "hash_algorithm": baseline.hash_algorithm,
            "signature_algorithm": baseline.signature_algorithm
        }

        data = json.dumps(data_dict, sort_keys=True).encode("utf-8")
        return hmac.new(self.key, data, hashlib.sha256).hexdigest()

    def verify_baseline(self, baseline: SignedBaseline) -> bool:
        """Verify baseline signature against stored signature."""
        expected = self.sign_baseline(baseline)
        return hmac.compare_digest(expected, baseline.signature)

    def sign_log_entry(self, entry: dict) -> str:
        """Sign a log entry with chain-of-trust HMAC."""
        entry_bytes = json.dumps(entry, sort_keys=True).encode("utf-8")
        chain_input = self._last_chain_hash + entry_bytes
        signature = hmac.new(self.key, chain_input, hashlib.sha256).hexdigest()
        self._last_chain_hash = bytes.fromhex(signature)
        return signature

    def verify_log_chain(self, log_path: Path) -> Tuple[bool, List[str]]:
        """Verify entire log chain integrity."""
        violations = []
        expected_hash = b"\x00" * 32

        with open(log_path, "r", encoding="utf-8") as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue

                try:
                    log_entry = json.loads(line)
                    stored_hmac = log_entry.get("hmac", "")
                    entry = log_entry.get("entry", {})

                    entry_bytes = json.dumps(entry, sort_keys=True).encode("utf-8")
                    chain_input = expected_hash + entry_bytes
                    computed_hmac = hmac.new(self.key, chain_input, hashlib.sha256).hexdigest()

                    if not hmac.compare_digest(stored_hmac, computed_hmac):
                        violations.append(f"Line {line_num}: HMAC mismatch")

                    expected_hash = bytes.fromhex(computed_hmac)
                except (json.JSONDecodeError, KeyError, ValueError) as e:
                    violations.append(f"Line {line_num}: Parse error - {e}")

        return len(violations) == 0, violations


class KeyManager:
    """Secure key lifecycle management for ETAF-WFIM."""

    def __init__(self, key_file: Path):
        self.key_file = key_file

    def generate_or_load(self) -> bytes:
        """Load existing key or generate cryptographically secure new key."""
        if self.key_file.exists():
            stat = self.key_file.stat()
            if stat.st_mode & 0o077:
                raise PermissionError(
                    f"Key file {self.key_file} has insecure permissions (mode {oct(stat.st_mode)}). "
                    f"Run: chmod 600 {self.key_file}"
                )
            return self.key_file.read_bytes()

        key = secrets.token_bytes(32)
        self.key_file.parent.mkdir(parents=True, exist_ok=True)
        self.key_file.write_bytes(key)
        self.key_file.chmod(0o600)
        return key

    def rotate_key(self) -> bytes:
        """Rotate key with archival of previous key."""
        if self.key_file.exists():
            archive = self.key_file.with_suffix(".key.old")
            self.key_file.rename(archive)
            archive.chmod(0o600)
        return self.generate_or_load()
