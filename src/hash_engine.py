#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ETAF-WFIM Hash Engine
Handles hashing of files, block devices, and directories.

Author: ANK
Institution: Ethiopian Air Force (ETAF)
Project: ETAF-CYBER-002
Classification: ETAF INTERNAL USE
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path
from typing import Tuple, Optional

from models import BaselineEntry, ComponentType
from crypto_engine import CryptoEngine


class HashEngine:
    """Production hash engine for firmware integrity verification."""

    def __init__(self, crypto: CryptoEngine):
        self.crypto = crypto

    def hash_component(self, name: str, path: str, 
                       component_type: ComponentType) -> BaselineEntry:
        """Compute complete hash and metadata for a firmware component."""
        target = Path(path)

        if not target.exists():
            raise FileNotFoundError(f"Component not found: {path}")

        stat = target.stat()

        if target.is_dir():
            file_hash = self.crypto.hash_directory(target)
            file_size = sum(
                f.stat().st_size for f in target.rglob("*") if f.is_file()
            )
        elif target.is_block_device() or target.is_char_device():
            file_hash, file_size = self._hash_block_device(target)
        else:
            file_hash, file_size = self.crypto.hash_file(target)

        from datetime import datetime
        return BaselineEntry(
            name=name,
            hash_algorithm=self.crypto.hash_algorithm,
            file_hash=file_hash,
            file_size=file_size,
            permissions=stat.st_mode,
            inode=stat.st_ino,
            mtime=stat.st_mtime,
            component_type=component_type.value,
            path=path,
            hash_timestamp=datetime.utcnow().isoformat()
        )

    def _hash_block_device(self, path: Path) -> Tuple[str, int]:
        """Hash a block device using dd for safe reading."""
        try:
            result = subprocess.run(
                ["dd", f"if={path}", "bs=4M", "status=none"],
                capture_output=True, check=True, timeout=300
            )
            return self.crypto.hash_bytes(result.stdout), len(result.stdout)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Timeout reading block device: {path}")
        except subprocess.CalledProcessError as e:
            raise RuntimeError(f"Failed to read block device {path}: {e.stderr.decode()}")

    def quick_check(self, path: str, expected_hash: str) -> Tuple[bool, Optional[str], int]:
        """Quick verification: size + mtime check first, then hash if needed."""
        target = Path(path)

        if not target.exists():
            return False, None, 0

        stat = target.stat()

        # Fast path: if size and mtime unchanged, likely clean
        # But we still hash for security — this is just for runtime optimization
        if target.is_dir():
            actual_hash = self.crypto.hash_directory(target)
        elif target.is_block_device():
            actual_hash, _ = self._hash_block_device(target)
        else:
            actual_hash, _ = self.crypto.hash_file(target)

        return actual_hash == expected_hash, actual_hash, stat.st_size
