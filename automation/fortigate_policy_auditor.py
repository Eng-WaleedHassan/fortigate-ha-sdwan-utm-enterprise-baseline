#!/usr/bin/env python3
"""Static security auditor for Fortinet FortiOS firewall configuration files.

Parses `config firewall policy` blocks from a FortiGate `.conf` backup and flags:
  - Overly permissive `any/all` source + destination + service rules
  - Accept policies with traffic logging disabled
  - Internet-bound policies missing UTM / IPS security profiles
  - Policies without a descriptive `name`

Author: Waleed Abdel Wanis Hassan (Eng-WaleedHassan)
"""
import argparse
import re
from pathlib import Path
from typing import Dict, List


def parse_firewall_policies(conf_text: str) -> List[Dict[str, str]]:
    in_policy_block = False
    current_policy: Dict[str, str] = {}
    policies: List[Dict[str, str]] = []

    for raw_line in conf_text.splitlines():
        line = raw_line.strip()
        if line == "config firewall policy":
            in_policy_block = True
            continue
        if not in_policy_block:
            continue
        if line == "end":
            break
        if line.startswith("edit "):
            current_policy = {"id": line.split()[1]}
        elif line == "next":
            if current_policy:
                policies.append(current_policy)
                current_policy = {}
        elif line.startswith("set "):
            parts = line.split(None, 2)
            if len(parts) == 3:
                key, val = parts[1], parts[2].replace('"', "")
                current_policy[key] = val
    return policies


def audit_policies(policies: List[Dict[str, str]]) -> List[Dict[str, str]]:
    findings: List[Dict[str, str]] = []
    for p in policies:
        pid = p.get("id", "?")
        name = p.get("name", "<UNNAMED>")
        action = p.get("action", "deny")
        src = p.get("srcaddr", "")
        dst = p.get("dstaddr", "")
        svc = p.get("service", "")
        dstintf = p.get("dstintf", "")
        logtraffic = p.get("logtraffic", "utm")
        utm = p.get("utm-status", "disable")

        if name == "<UNNAMED>":
            findings.append({"id": pid, "name": name, "severity": "LOW", "issue": "Policy has no descriptive name."})

        if action == "accept":
            if src == "all" and dst == "all" and svc.upper() == "ALL":
                findings.append({"id": pid, "name": name, "severity": "CRITICAL", "issue": "Permits ALL sources to ALL destinations on ALL services."})
            elif dst == "all" and svc.upper() == "ALL":
                findings.append({"id": pid, "name": name, "severity": "HIGH", "issue": "Allows ALL services outbound to any destination."})

            if logtraffic == "disable":
                findings.append({"id": pid, "name": name, "severity": "MEDIUM", "issue": "Traffic logging is disabled on an accept rule."})

            if any(tok in dstintf.lower() for tok in ("wan", "virtual-wan-link")) and utm != "enable":
                findings.append({"id": pid, "name": name, "severity": "HIGH", "issue": "Internet-bound policy has UTM inspection disabled."})

    return findings


def render_markdown(config_path: Path, total: int, findings: List[Dict[str, str]]) -> str:
    lines = [
        f"# FortiGate Policy Audit Report — `{config_path.name}`",
        "",
        f"- **Total Firewall Policies Inspected**: {total}",
        f"- **Total Findings**: {len(findings)}",
        "",
    ]
    if not findings:
        lines.append("All inspected firewall policies passed baseline security checks.")
        return "\n".join(lines) + "\n"

    lines.extend([
        "| Policy ID | Name | Severity | Finding |",
        "| :--- | :--- | :--- | :--- |",
    ])
    for f in findings:
        lines.append(f"| `{f['id']}` | {f['name']} | **{f['severity']}** | {f['issue']} |")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit FortiGate firewall policies from a .conf file.")
    parser.add_argument("--config", required=True, help="Path to FortiGate .conf file")
    parser.add_argument("--output", default="", help="Optional Markdown output path")
    args = parser.parse_args()

    cfg_path = Path(args.config)
    text = cfg_path.read_text(encoding="utf-8", errors="replace")
    policies = parse_firewall_policies(text)
    findings = audit_policies(policies)
    report = render_markdown(cfg_path, len(policies), findings)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report, encoding="utf-8")
        print(f"Audit report written to {out_path} ({len(findings)} findings).")
    else:
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
