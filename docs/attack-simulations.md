# Attack Simulations

This lab includes 3 attack simulation scenarios that generate realistic telemetry and validate detection rule coverage. Each scenario documents the full **attack → detect → investigate** cycle.

## Overview

| Scenario | ATT&CK Techniques | Simulates | Detections Validated |
|---|---|---|---|
| [Credential Dumping](../simulations/01-credential-dumping.md) | T1003.001, T1003.003, T1003.006 | Attacker dumping credentials from LSASS, NTDS, and via DCSync | 4 rules |
| [Lateral Movement](../simulations/02-lateral-movement.md) | T1021.001, T1570, T1047 | Attacker moving between hosts using stolen credentials | 3 rules |
| [Persistence & Evasion](../simulations/03-persistence-evasion.md) | T1543.003, T1547.001, T1053.005, T1070.001 | Attacker establishing persistence and covering tracks | 4 rules |

## Tools Used

### Atomic Red Team (Recommended)

[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) provides small, portable tests mapped to ATT&CK techniques. Each test generates specific telemetry that our detection rules are designed to catch.

```powershell
# Install on a Windows endpoint in the lab
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics

# Run a specific test
Invoke-AtomicTest T1003.001   # LSASS Memory Dump
Invoke-AtomicTest T1003.003   # NTDS via Shadow Copy
Invoke-AtomicTest T1543.003   # New Service
```

### Manual Simulation

For scenarios where Atomic Red Team isn't available, each simulation doc includes manual commands using built-in Windows tools (net.exe, schtasks.exe, reg.exe, etc.).

## How to Use These Scenarios

1. **Prepare** — Ensure Splunk is ingesting logs from all endpoints (verify with queries in [Log Sources](https://github.com/develku/SIEM-Detection-Lab/blob/main/docs/02-Log-Sources.md))
2. **Simulate** — Run the attack commands from the scenario doc on the appropriate VM
3. **Detect** — Open the relevant dashboard and verify alerts fire
4. **Investigate** — Follow the investigation workflow in the scenario doc
5. **Document** — Take screenshots for your portfolio

## Attack Chain Diagram

```
Scenario 1: Credential Dumping
  Attacker (Kali) ──▶ LSASS Dump (T1003.001) ──▶ NTDS via Shadow Copy (T1003.003) ──▶ DCSync (T1003.006)
      │                     │                            │                                │
      ▼                     ▼                            ▼                                ▼
  Detection:         Sysmon Event 10            Sysmon Event 1                    Security Event 4662
                     lsass-memory-dump.spl      ntds-shadow-copy.spl              dcsync-detection.spl

Scenario 2: Lateral Movement
  Compromised Host ──▶ PsExec (T1570) ──▶ RDP (T1021.001) ──▶ WMI (T1047)
       │                    │                   │                   │
       ▼                    ▼                   ▼                   ▼
  Detection:          Sysmon Event 1      Security Event 4624   Sysmon Event 1
                      psexec-execution    rdp-lateral-movement  wmi-remote-execution

Scenario 3: Persistence & Evasion
  Attacker ──▶ New Service (T1543.003) ──▶ Run Key (T1547.001) ──▶ Sched Task (T1053.005) ──▶ Clear Logs (T1070.001)
     │                │                         │                         │                         │
     ▼                ▼                         ▼                         ▼                         ▼
  Detection:    System Event 7045         Sysmon Event 13          Sysmon Event 1           Security Event 1102
                new-service-created       registry-run-key         scheduled-task-created    event-log-cleared
```

## Expected Dashboard Activity

After running each simulation, check these dashboards:

| Simulation | Primary Dashboard | Expected Activity |
|---|---|---|
| Credential Dumping | Endpoint Process Activity | LSASS Access panel lights up, suspicious process in table |
| Lateral Movement | Authentication Overview | Type 3/10 logons spike, new source IPs appear |
| Persistence & Evasion | Persistence Mechanisms | New service, registry key, and scheduled task appear |
| All scenarios | Alert Summary | Corresponding detection rules trigger |
