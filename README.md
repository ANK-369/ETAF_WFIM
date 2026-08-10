# ETAF Weapon System Firmware Integrity Monitor (ETAF-WFIM)

**Classification: ETAF INTERNAL USE**

**Author: ANK**  
**Institution: Ethiopian Air Force (ETAF)**  
**Project Code: ETAF-CYBER-002**  
**Version: 1.0.0-PROD**

---

## Overview

ETAF-WFIM is a production-grade firmware integrity monitoring system for Ethiopian Air Force embedded military systems. It verifies firmware integrity at boot time and continuously during runtime, providing tamper-evident logging with HMAC-SHA256 chain-of-trust.

## Features

- **Zero External Dependencies** — Uses only Python 3 standard library
- **HMAC-SHA256 Signed Baselines** — Tamper-evident root of trust
- **Boot-Time Verification** — Verifies all components before system boot
- **Runtime Monitoring** — Lightweight periodic checks every 5 minutes
- **Chain-of-Trust Logging** — Each log entry cryptographically linked
- **Configurable Tamper Response** — log | alert | lockdown
- **Block Device Support** — Hashes raw flash/eMMC partitions
- **Directory Hashing** — Merkle-like hashing for filesystem verification
- **Privilege Dropping** — Runs as root to bind, drops to unprivileged user

## Quick Start

### Development Mode

```bash
cd ETAF_Project_B_WFIM
python3 -m pytest tests/ -v

# Create test baseline
sudo python3 src/main.py --create-baseline --config config/development.json

# Verify
sudo python3 src/main.py --verify-boot --config config/development.json
```

### Production Deployment

```bash
# 1. Create service account
sudo useradd -r -s /bin/false etaf-wfim

# 2. Deploy
sudo mkdir -p /opt/etaf-wfim
sudo cp -r src/ config/ /opt/etaf-wfim/
sudo chown -R etaf-wfim:etaf-wfim /opt/etaf-wfim

# 3. Create baseline (on CLEAN system)
sudo python3 /opt/etaf-wfim/src/main.py --create-baseline --config /opt/etaf-wfim/config.json

# 4. Install service
sudo cp systemd/etaf-wfim.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable etaf-wfim

# 5. Reboot and verify
sudo reboot
```

## Project Structure

```
ETAF_Project_B_WFIM/
├── src/
│   ├── __init__.py              # Package init with ETAF metadata
│   ├── models.py                # Type-safe data models
│   ├── config.py                # Configuration validation
│   ├── crypto_engine.py         # HMAC signing, key management
│   ├── hash_engine.py           # File/directory/block device hashing
│   ├── baseline_manager.py      # Baseline creation and verification
│   ├── alert_manager.py         # Violation alerting
│   ├── monitor.py               # Main orchestrator
│   └── main.py                  # CLI entry point
├── tests/
│   ├── test_crypto.py           # Crypto engine tests
│   └── test_baseline.py         # Baseline manager tests
├── config/
│   ├── production.json          # Production configuration
│   └── development.json         # Development configuration
├── systemd/
│   └── etaf-wfim.service        # Systemd service definition
├── docs/
│   └── ETAF_WFIM_Complete_Guide.md  # Full deployment guide
├── requirements.txt
└── README.md
```

## Monitored Components

| Component | Type | ETAF System |
|-----------|------|-------------|
| U-Boot | Bootloader | All embedded systems |
| Kernel | Kernel | Linux-based systems |
| DeviceTree | DTB | ARM-based systems |
| RootFS | Filesystem | Mission computers |
| RadioFirmware | Firmware | Secure radios, UAV links |
| TargetingFPGA | FPGA Bitstream | Fire control systems |
| SecureConfig | Config | Crypto parameters |
| SecureElement | TPM/SE | Systems with hardware security |

## Commands

| Command | Purpose |
|---------|---------|
| `--create-baseline` | Create signed baseline on clean system |
| `--verify-boot` | Boot-time verification |
| `--monitor` | Continuous runtime monitoring |
| `--health` | Show system health status |
| `--verify-logs` | Verify tamper-evident log chain |
| `--version` | Show version information |

## Security

- **Tamper-evident logs** — HMAC chain prevents log deletion/modification
- **Signed baselines** — Configuration cannot be modified without detection
- **Secure key storage** — 0o600 permissions, permission validation
- **Privilege dropping** — Minimizes attack surface after initialization
- **No network** — 100% air-gapped, zero external dependencies

## Testing

```bash
# Run all tests
python3 -m pytest tests/ -v

# Run with coverage
python3 -m pytest tests/ --cov=src --cov-report=html
```

## Research Context

This project is part of ANK's cybersecurity degree research at the Ethiopian Air Force, demonstrating practical firmware integrity verification for resource-constrained military embedded systems without TPM hardware.

## License

**ETAF INTERNAL USE ONLY** — Not for public distribution.

---

**"For God and Country — Ethiopia"**
