# SD-WAN & HA Failover Validation Runbook

Run this test quarterly during a scheduled 30-minute maintenance window:

1. Start continuous pings from a user VLAN workstation to HQ ERP (`10.10.20.25`) and `1.1.1.1`.
2. Unplug `wan1` on `HQ-FGT-01` and verify SD-WAN shifts active sessions to `wan2` within 5 seconds (`diagnose sys sdwan health-check`).
3. Reconnect `wan1` and confirm clean failback after `recoverytime` (5 seconds).
4. Execute `execute ha failover set 1` on `HQ-FGT-01` and confirm `HQ-FGT-02` assumes Active state with <= 2 lost ICMP packets (session pickup active).
5. Verify OSPF neighbor adjacency (`get router info ospf neighbor`) stays `Full` across failover.
