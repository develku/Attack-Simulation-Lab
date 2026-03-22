# Attack Simulation Lab

Adversary emulation scenarios using Atomic Red Team to validate SIEM detection coverage. 3 attack scenarios covering 10 MITRE ATT&CK techniques across the credential theft → lateral movement → persistence kill chain.

Each scenario documents the full **attack → detect → investigate → contain** cycle, simulating how a SOC analyst would handle a real intrusion.

## Attack Scenarios

| Scenario | ATT&CK Techniques | Kill Chain Phase | Detections Validated |
|---|---|---|---|
| [Credential Dumping](simulations/01-credential-dumping.md) | T1003.001, T1003.003, T1003.006 | Initial compromise → credential theft | 4 rules |
| [Lateral Movement](simulations/02-lateral-movement.md) | T1021.001, T1570, T1047 | Credential use → host-to-host movement | 3 rules |
| [Persistence & Evasion](simulations/03-persistence-evasion.md) | T1543.003, T1547.001, T1053.005, T1070.001 | Foothold → persistence → cover tracks | 4 rules |

## MITRE ATT&CK Coverage

```
                         Kill Chain Progression
                         ═══════════════════════

 Credential Access          Lateral Movement         Persistence / Evasion
 ─────────────────          ────────────────         ─────────────────────
 T1003.001 LSASS Dump       T1021.001 RDP            T1543.003 New Service
 T1003.003 NTDS Copy        T1570    PsExec           T1547.001 Registry Run Key
 T1003.006 DCSync           T1047    WMI               T1053.005 Scheduled Task
                                                      T1070.001 Log Clearing

     Scenario 1 ──────────▶ Scenario 2 ──────────▶ Scenario 3
```

## Expected Detection Outcomes

Each scenario maps to specific detection rules in the [Detection-Engineering-Lab](https://github.com/develku/Detection-Engineering-Lab):

| Technique | Expected Detection | Dashboard |
|---|---|---|
| T1003.001 LSASS Dump | [lsass-memory-dump.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/credential-access/lsass-memory-dump.spl) | Authentication Overview |
| T1003.003 NTDS Copy | [ntds-shadow-copy.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/credential-access/ntds-shadow-copy.spl) | Endpoint Process Activity |
| T1003.006 DCSync | [dcsync-detection.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/credential-access/dcsync-detection.spl) | Authentication Overview |
| T1021.001 RDP | [rdp-lateral-movement.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/lateral-movement/rdp-lateral-movement.spl) | Network Connections |
| T1570 PsExec | [psexec-execution.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/lateral-movement/psexec-execution.spl) | Endpoint Process Activity |
| T1047 WMI | [wmi-remote-execution.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/lateral-movement/wmi-remote-execution.spl) | Endpoint Process Activity |
| T1543.003 Service | [new-service-created.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/persistence/new-service-created.spl) | Persistence Mechanisms |
| T1547.001 Run Key | [registry-run-key.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/persistence/registry-run-key.spl) | Persistence Mechanisms |
| T1053.005 Sched Task | [scheduled-task-created.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/privilege-escalation/scheduled-task-created.spl) | Endpoint Process Activity |
| T1070.001 Log Clear | [event-log-cleared.spl](https://github.com/develku/Detection-Engineering-Lab/blob/main/detections/defense-evasion/event-log-cleared.spl) | Alert Summary |

## Prerequisites

| Requirement | Purpose |
|---|---|
| [AD-Lab-Setup](https://github.com/develku/AD-Lab-Setup) | Windows AD domain with DC + 2 workstations |
| [SIEM-Detection-Lab](https://github.com/develku/SIEM-Detection-Lab) | Splunk server with forwarders deployed |
| [Detection-Engineering-Lab](https://github.com/develku/Detection-Engineering-Lab) | Detection rules loaded into Splunk |
| Kali Linux or Windows attack host | Atomic Red Team + offensive tools |
| Sysmon deployed on all endpoints | Required for process-level telemetry |

## How to Use

1. **Deploy infrastructure** — Set up AD ([AD-Lab-Setup](https://github.com/develku/AD-Lab-Setup)) and Splunk ([SIEM-Detection-Lab](https://github.com/develku/SIEM-Detection-Lab))
2. **Load detections** — Import rules from [Detection-Engineering-Lab](https://github.com/develku/Detection-Engineering-Lab) into Splunk
3. **Run scenarios in order** — Start with Credential Dumping (Scenario 1) since later scenarios build on compromised credentials
4. **Validate detections** — Check Splunk dashboards for alerts after each attack step
5. **Practice investigation** — Follow the investigation workflow in each scenario doc

## Documentation

- [Attack Simulations Guide](docs/attack-simulations.md) — Overview, tools, and workflow

## Project Structure

```
Attack-Simulation-Lab/
├── simulations/
│   ├── 01-credential-dumping.md    LSASS, NTDS, DCSync
│   ├── 02-lateral-movement.md     RDP, PsExec, WMI
│   └── 03-persistence-evasion.md  Services, registry, scheduled tasks, log clearing
└── docs/
    └── attack-simulations.md      Overview and methodology
```

## Related Projects

This lab is part of a multi-project SOC environment:

| Project | Purpose |
|---|---|
| [AD-Lab-Setup](https://github.com/develku/AD-Lab-Setup) | Windows Active Directory infrastructure |
| [SIEM-Detection-Lab](https://github.com/develku/SIEM-Detection-Lab) | Splunk SIEM deployment and log collection |
| [Detection-Engineering-Lab](https://github.com/develku/Detection-Engineering-Lab) | Detection rules, dashboards, and tuning |
| **Attack-Simulation-Lab** (this repo) | Adversary emulation and attack validation |
