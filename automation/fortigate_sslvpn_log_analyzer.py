#!/usr/bin/env python3
"""Parses FortiGate SSL-VPN syslog exports to detect brute-force IPs and build a Threat Feed blocklist.

Author: Waleed Abdel Wanis Hassan (Eng-WaleedHassan)
"""
import argparse
import re
from collections import Counter, defaultdict
from pathlib import Path

KV_PATTERN = re.compile(r'(\w+)=(?:"([^"]*)"|(\S+))')


def parse_log(log_path: Path):
    fail_counts = Counter()
    targeted_users = defaultdict(set)

    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        fields = {m.group(1): (m.group(2) if m.group(2) is not None else m.group(3)) for m in KV_PATTERN.finditer(line)}
        if fields.get("action") == "ssl-login-fail" and "remip" in fields:
            ip = fields["remip"]
            fail_counts[ip] += 1
            if "user" in fields:
                targeted_users[ip].add(fields["user"])
    return fail_counts, targeted_users


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze FortiGate SSL-VPN failed logins.")
    parser.add_argument("--log", required=True, help="Path to FortiGate syslog file")
    parser.add_argument("--threshold", type=int, default=3, help="Failed attempts threshold to block IP")
    parser.add_argument("--blocklist-out", default="", help="Path to write plain-text FortiGate IP threat feed")
    parser.add_argument("--report-out", default="", help="Path to write Markdown summary report")
    args = parser.parse_args()

    counts, users = parse_log(Path(args.log))
    offenders = [(ip, cnt) for ip, cnt in counts.most_common() if cnt >= args.threshold]

    if args.blocklist_out:
        bp = Path(args.blocklist_out)
        bp.parent.mkdir(parents=True, exist_ok=True)
        bp.write_text("\n".join(ip for ip, _ in offenders) + ("\n" if offenders else ""), encoding="utf-8")

    lines = [
        "# FortiGate SSL-VPN Brute-Force Analysis",
        "",
        f"- **Threshold**: >= {args.threshold} failed logins",
        f"- **Blocked IPs Identified**: {len(offenders)}",
        "",
        "| Source IP | Failed Attempts | Targeted Usernames |",
        "| :--- | ---: | :--- |",
    ]
    for ip, cnt in offenders:
        lines.append(f"| `{ip}` | {cnt} | {', '.join(sorted(users[ip]))} |")

    report_md = "\n".join(lines) + "\n"
    if args.report_out:
        rp = Path(args.report_out)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(report_md, encoding="utf-8")
        print(f"SSL-VPN report written to {rp} ({len(offenders)} IPs flagged).")
    else:
        print(report_md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
