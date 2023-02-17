# Fortinet FortiGate HA, SD-WAN, UTM & Security Automation Baseline (NSE 4)

Production-ready **FortiOS 7.4+** configuration library and Python security automation tools covering **Active-Passive High Availability**, **Dual-ISP SD-WAN with Performance SLAs**, **IKEv2 IPsec VPN**, **UTM / IPS / Web Filter / App Control / Deep SSL Inspection**, **External Threat Feeds**, and **Static Policy & Syslog Auditing**.

## Reference Architecture

![FortiGate Enterprise Architecture](docs/images/architecture.png)

## Implementation Workflow

![FortiGate Rollout Flow](docs/images/deployment-flow.png)

## Quick Start (Python Security Tools)

```bash
# 1. Audit any FortiGate .conf export for overly permissive rules or missing UTM/logging
python3 automation/fortigate_policy_auditor.py --config fortigate/branch-fgt-template.conf --output reports/fgt-audit.md

# 2. Parse FortiGate SSL-VPN syslog for brute-force IPs and generate an External Threat Feed blocklist
python3 automation/fortigate_sslvpn_log_analyzer.py --log automation/sample_fortigate_vpn.log --threshold 3 --blocklist-out reports/blocklist.txt --report-out reports/vpn-bruteforce.md
```


## Field Notes & Production Gotchas

- Disable `override` on FortiGate HA cluster members in production so a rebooted primary unit does not preempt traffic before BGP/IPsec tunnels and SD-WAN SLA health checks stabilize.

## Real-World Enterprise Context (Saudi Arabia & Egypt)

Enterprise perimeter & branch security using FortiGate Active-Passive HA cluster (FG-200F/600F) in Riyadh/Cairo with Dual-ISP SD-WAN (STC + Mobily / WE + Vodafone), IPsec site-to-site tunnels, Deep SSL Inspection, and IPS/WebFilter UTM profiles.

## Prerequisites & Target Environment

| Requirement | Specification |
|---|---|
| **Appliances** | 2x FortiGate NGFW (identical hardware & FortiOS 7.2/7.4) with UTM license |
| **Connectivity** | 2x dedicated ISP links with static public IPs + 2x HA heartbeat cables |
| **Tooling** | SSH/HTTPS admin access + Python 3.10+ for policy/SSL-VPN log auditing |
| **Ports** | UDP 500/4500 (IPsec), TCP 443/10443 (HTTPS/SSL-VPN), TCP 514/6514 (Syslog/FAZ) |

## Quick-Start Implementation Steps

1. **Clone & Review Parameters:**
   ```bash
   git clone https://github.com/Eng-WaleedHassan/fortigate-ha-sdwan-utm-enterprise-baseline.git
   cd fortigate-ha-sdwan-utm-enterprise-baseline
   ```
2. **Stage & Apply Network/Firewall Configurations:**
   Take a full configuration backup first, update site IPs/ASNs/PSKs in `fortigate/branch-fgt-template.conf`, `fortigate/hq-branch-ipsec-vpn.conf`, `fortigate/hq-fgt-01-ha-cluster.conf`, and apply during the Friday 02:00–05:00 maintenance window.
3. **Execute Python Tooling / Audits:**
   ```bash
   python3 automation/backup_network_configs.py
   python3 automation/fortigate_policy_auditor.py
   ```

## Post-Deployment Verification Commands

```bash
get system ha status && diagnose sys sdwan health-check
diagnose vpn ike gateway list && get router info routing-table all
diagnose sys session stat && diagnose ips anomaly list
```

## KSA & Egypt Multi-Site Topology & IP Plan

![fortigate-ha-sdwan-utm-enterprise-baseline Topology](docs/images/topology-and-matrix.png)

## Enterprise IP Addressing & VLAN Allocation Plan (KSA & Egypt)

| Site / Segment | Subnet / CIDR | VLAN | Purpose & Security Zone |
|---|---|---|---|
| **Riyadh HQ — Core Servers & AD** | `10.10.10.0/24` | VLAN 10 | Domain Controllers, AD CS PKI, DNS/DHCP, Management |
| **Riyadh HQ — ERP & App Tier** | `10.10.20.0/24` | VLAN 20 | SQL Always On, VMware vCenter, ERP/SharePoint/RDS |
| **Riyadh HQ — Backup & Storage** | `10.10.30.0/24` | VLAN 30 | Veeam v12 Hardened Linux Immutable Repo, iSCSI/vSAN |
| **Cairo Operations / DR Site** | `10.20.10.0/24` | VLAN 10 | Cairo Local DC, Branch File Sync, Secondary Firewall |
| **Regional Branches (Jeddah/Dammam/Alex)** | `10.30.0.0/16` | VLAN 40 | Branch Users, POS/Kiosk, Branch Switching & Wi-Fi |
| **Azure UAE North Hub & Spokes** | `10.100.0.0/16` | Cloud VNet | GatewaySubnet, Azure Firewall, Private Endpoints, AVD |
| **Isolated OT / Medical IoT / Quarantine** | `10.90.0.0/24` | VLAN 90/999 | Zero-Trust Isolated Zone (No Direct Internet Egress) |


## Notion Workspace Integration

Import the bundled `notion/` folder (`notion/Notion-Project-Hub.md` + `notion/implementation-tasks.csv`) directly into **Notion** (*Settings → Import → Markdown & CSV*) for an interactive project hub and task board.

## Author, Services & Direct Contact

**Waleed Abdel Wanis Hassan Hassanin** — *Senior IT Infrastructure & Systems Engineer | Founder of ServaSpace*  
12+ years of hands-on enterprise experience across **Saudi Arabia (Riyadh — Council of Cooperative Societies, 2015–2024; Al Sabiqat Technical Consultant, 2024–Present)** and **Egypt (Cairo — Independent Senior Consultant & Founder of ServaSpace)**.

- **Personal CV & Portfolio Website:** [https://waleedhassan.servaspace.com](https://waleedhassan.servaspace.com) *(Official ATS Executive CV & PDF)*
- **Enterprise IT & Cloud Services:** [https://servaspace.com](https://servaspace.com)
- **WhatsApp (Primary):** [+20 103 7777 823](https://wa.me/201037777823)
- **WhatsApp (Secondary):** [+20 155 44 82 882](https://wa.me/201554482882)
- **LinkedIn:** [https://www.linkedin.com/in/Eng-WaleedHassan](https://www.linkedin.com/in/Eng-WaleedHassan)
- **GitHub:** [https://github.com/Eng-WaleedHassan](https://github.com/Eng-WaleedHassan)
- **Email:** [eng.waleedhassan12@gmail.com](mailto:eng.waleedhassan12@gmail.com)
- **Certifications:** Fortinet NSE 4 FortiOS (2026) | Microsoft SC-300, AZ-104, MD-102 (2026) | Cisco CCNP Enterprise | MCSE (Cloud, Productivity, SharePoint, Server) | MCSA | Veeam & VMware Enterprise Specialist
