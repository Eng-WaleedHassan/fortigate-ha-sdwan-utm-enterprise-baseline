#!/usr/bin/env python3
"""Automated configuration backup utility for FortiGate (REST API) and Cisco IOS/IOS-XE (SSH).

Credentials are read strictly from environment variables:
  - FGT_API_TOKEN : Read-only FortiOS REST API token
  - NET_SSH_USER  : Cisco SSH username
  - NET_SSH_PASS  : Cisco SSH password

Author: Waleed Abdel Wanis Hassan (Eng-WaleedHassan)
"""
import argparse
import datetime
import os
import sys
from pathlib import Path

import requests
import yaml

try:
    from netmiko import ConnectHandler
except ImportError:
    ConnectHandler = None


def backup_fortigate(device: dict, token: str, out_dir: Path, stamp: str) -> None:
    url = f"https://{device['host']}:{device.get('port', 443)}/api/v2/monitor/system/config/backup?scope=global"
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(url, headers=headers, verify=device.get("verify_ssl", True), timeout=20)
    resp.raise_for_status()
    target = out_dir / f"{device['name']}_{stamp}.conf"
    target.write_bytes(resp.content)
    print(f"[OK] FortiGate backup saved: {target}")


def backup_cisco(device: dict, user: str, password: str, out_dir: Path, stamp: str) -> None:
    if ConnectHandler is None:
        raise RuntimeError("netmiko is not installed. Run: pip install -r automation/requirements.txt")
    conn = ConnectHandler(
        device_type=device.get("device_type", "cisco_ios"),
        host=device["host"],
        username=user,
        password=password,
    )
    try:
        running_cfg = conn.send_command("show running-config")
        target = out_dir / f"{device['name']}_{stamp}.cfg"
        target.write_text(running_cfg, encoding="utf-8")
        print(f"[OK] Cisco backup saved: {target}")
    finally:
        conn.disconnect()


def main() -> int:
    parser = argparse.ArgumentParser(description="Backup FortiGate and Cisco configurations.")
    parser.add_argument("--inventory", required=True, help="Path to YAML device inventory")
    parser.add_argument("--backup-dir", default="./backups", help="Directory to store backups")
    args = parser.parse_args()

    inv = yaml.safe_load(Path(args.inventory).read_text(encoding="utf-8"))
    out_dir = Path(args.backup_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")

    fgt_token = os.getenv("FGT_API_TOKEN", "")
    ssh_user = os.getenv("NET_SSH_USER", "")
    ssh_pass = os.getenv("NET_SSH_PASS", "")

    for fgt in inv.get("fortigates", []):
        if not fgt_token:
            print(f"[SKIP] {fgt['name']}: FGT_API_TOKEN not set.", file=sys.stderr)
            continue
        try:
            backup_fortigate(fgt, fgt_token, out_dir, stamp)
        except Exception as exc:
            print(f"[ERROR] {fgt['name']}: {exc}", file=sys.stderr)

    for sw in inv.get("cisco_devices", []):
        if not ssh_user or not ssh_pass:
            print(f"[SKIP] {sw['name']}: NET_SSH_USER / NET_SSH_PASS not set.", file=sys.stderr)
            continue
        try:
            backup_cisco(sw, ssh_user, ssh_pass, out_dir, stamp)
        except Exception as exc:
            print(f"[ERROR] {sw['name']}: {exc}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
