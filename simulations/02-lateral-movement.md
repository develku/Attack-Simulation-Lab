# Simulation 02: Lateral Movement

### What You'll Learn

- How lateral movement techniques (PsExec, RDP, WMI) work and why attackers use them to spread across a network after gaining a foothold
- Which Windows Event IDs (4624, 4648, 4672, 7045) and Sysmon events (Event 1, 3, 11, 17/18) reveal movement between hosts
- How to write SPL queries that correlate source and destination hosts to trace an attacker's path
- How to investigate lateral movement alerts by identifying the entry point, the compromised account, and what commands ran on the target
- How to recommend containment actions like network segmentation, LAPS, and restricting admin share access

### Why This Matters in the Real World

Lateral movement is how a single compromised workstation turns into a full network breach. Attackers rarely land directly on the server that holds the data they want -- they pivot through multiple hosts using stolen credentials and built-in Windows tools like PsExec and WMI. As a SOC analyst, you need to recognize these patterns quickly because every minute of undetected lateral movement means the attacker is closer to domain admin and your most sensitive systems.

## Objective

Simulate common lateral movement techniques that attackers use to spread across the network after gaining initial access. Validate that Splunk detections and dashboards correctly identify PsExec, RDP, and WMI-based movement between hosts.

## MITRE ATT&CK Mapping

| Technique ID | Technique Name | Tactic |
|---|---|---|
| T1021.001 | Remote Services: Remote Desktop Protocol | Lateral Movement |
| T1021.002 | Remote Services: SMB/Windows Admin Shares | Lateral Movement |
| T1047 | Windows Management Instrumentation | Execution / Lateral Movement |
| T1570 | Lateral Tool Transfer | Lateral Movement |

## Prerequisites

### Lab Environment

- **Source Host**: Windows 10/11 workstation (`WIN10-PC01`) -- attacker's foothold
- **Target Host**: Windows 10/11 workstation or server (`WIN10-PC02` or `SRV01`)
- **Domain Controller**: Windows Server 2019/2022 (`DC01`)
- **Credentials**: Domain admin or local admin on target (simulating post-credential-dump access)
- **Splunk**: Universal Forwarder + Sysmon on both source and target hosts

### Tools Required

- [Atomic Red Team](https://github.com/redcanaryco/invoke-atomicredteam) (installed on source host)
- PsExec (Sysinternals Suite)
- Built-in Windows tools (mstsc.exe, wmic.exe, PowerShell remoting)

### Pre-Simulation Checklist

- [ ] Sysmon Events 1 (ProcessCreate), 3 (NetworkConnect), 11 (FileCreate), 17/18 (PipeEvent) enabled
- [ ] Windows Security Events 4624, 4648, 4672 auditing enabled on target hosts
- [ ] System Event 7045 (service creation) captured on target hosts
- [ ] Both source and target hosts are forwarding to Splunk
- [ ] Detection rules for lateral movement are enabled
- [ ] Baseline alert count before starting

---

## Attack Chain

### Phase 1: PsExec Lateral Movement (T1021.002 / T1570)

PsExec creates a named pipe and installs a temporary service on the remote host to execute commands. This is one of the most common lateral movement methods used by real-world adversaries and penetration testers.

#### Step 1A: PsExec via Atomic Red Team

```powershell
# T1021.002 Test #1 — Map admin shares
Invoke-AtomicTest T1021.002 -TestNumbers 1

# T1570 Test #1 — Copy file to remote host via admin share
Invoke-AtomicTest T1570 -TestNumbers 1
```

#### Step 1B: Manual PsExec Execution

```cmd
# Execute command on remote host
PsExec.exe \\WIN10-PC02 -u LAB\administrator -p <password> cmd.exe /c "whoami && hostname && ipconfig"

# Execute PowerShell remotely
PsExec.exe \\WIN10-PC02 -u LAB\administrator -p <password> powershell.exe -Command "Get-Process; Get-Service"

# Copy and execute payload
copy C:\Tools\payload.exe \\WIN10-PC02\C$\Windows\Temp\payload.exe
PsExec.exe \\WIN10-PC02 -u LAB\administrator -p <password> C:\Windows\Temp\payload.exe
```

**What to observe:**

| Event | Source | What Happens |
|---|---|---|
| Sysmon Event 1 | Source host | PsExec.exe process creation |
| Sysmon Event 3 | Source host | Outbound SMB connection (port 445) to target |
| Sysmon Event 17/18 | Target host | Named pipe creation (`\PSEXESVC`) |
| System Event 7045 | Target host | PSEXESVC service installed |
| Security Event 4624 | Target host | Logon Type 3 (Network) from source IP |
| Security Event 4672 | Target host | Special privileges assigned (admin logon) |

### Phase 2: Remote Desktop Protocol (T1021.001)

RDP is commonly used by attackers who prefer an interactive session on the target. It generates distinctive authentication events.

#### Step 2A: RDP via Atomic Red Team

```powershell
# T1021.001 Test #1 — RDP connection
Invoke-AtomicTest T1021.001 -TestNumbers 1
```

#### Step 2B: Manual RDP Connection

```cmd
# Enable RDP on target (if needed for testing)
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f
netsh advfirewall firewall set rule group="remote desktop" new enable=Yes

# Connect via RDP from source
mstsc /v:WIN10-PC02
```

**What to observe:**

| Event | Source | What Happens |
|---|---|---|
| Sysmon Event 1 | Source host | `mstsc.exe` process creation |
| Sysmon Event 3 | Source host | Outbound connection to port 3389 |
| Security Event 4624 | Target host | Logon Type 10 (RemoteInteractive) |
| Security Event 4672 | Target host | Special privileges if admin account used |
| Sysmon Event 1 | Target host | `rdpclip.exe`, `taskmgr.exe`, etc. spawned under session |

### Phase 3: WMI Lateral Movement (T1047)

Windows Management Instrumentation allows remote command execution without installing a service. It is stealthier than PsExec and often harder to detect.

#### Step 3A: WMI via Atomic Red Team

```powershell
# T1047 Test #1 — WMI Reconnaissance Users
Invoke-AtomicTest T1047 -TestNumbers 1

# T1047 Test #2 — WMI Reconnaissance Processes
Invoke-AtomicTest T1047 -TestNumbers 2

# T1047 Test #3 — WMI Reconnaissance Software
Invoke-AtomicTest T1047 -TestNumbers 3
```

#### Step 3B: Manual WMI Execution

```cmd
# Remote process execution via WMIC
wmic /node:"WIN10-PC02" /user:"LAB\administrator" /password:"<password>" process call create "cmd.exe /c whoami > C:\Windows\Temp\wmi_output.txt"

# Remote process execution via PowerShell WMI
Invoke-WmiMethod -ComputerName WIN10-PC02 -Class Win32_Process -Name Create -ArgumentList "powershell.exe -Command Get-Process | Out-File C:\Windows\Temp\ps_output.txt"

# WinRM / PSRemoting (often used alongside WMI)
Enter-PSSession -ComputerName WIN10-PC02 -Credential LAB\administrator
Invoke-Command -ComputerName WIN10-PC02 -ScriptBlock { whoami; hostname; ipconfig }
```

**What to observe:**

| Event | Source | What Happens |
|---|---|---|
| Sysmon Event 1 | Source host | `wmic.exe` or `powershell.exe` process creation |
| Sysmon Event 3 | Source host | Outbound connection to port 135 (RPC) then dynamic port |
| Sysmon Event 1 | Target host | `wmiprvse.exe` spawning `cmd.exe` or `powershell.exe` |
| Security Event 4624 | Target host | Logon Type 3 (Network) from source IP |
| Security Event 4672 | Target host | Special privileges assigned |

### Cleanup

```powershell
Invoke-AtomicTest T1021.002 -TestNumbers 1 -Cleanup
Invoke-AtomicTest T1570 -TestNumbers 1 -Cleanup
Invoke-AtomicTest T1047 -TestNumbers 1,2,3 -Cleanup

# Manual cleanup
del \\WIN10-PC02\C$\Windows\Temp\payload.exe
del \\WIN10-PC02\C$\Windows\Temp\wmi_output.txt
del \\WIN10-PC02\C$\Windows\Temp\ps_output.txt
```

---

## Expected Detections

### Detection Rules That Should Fire

| Rule | Technique | Severity | Log Source |
|---|---|---|---|
| PsExec Service Installation | T1021.002 | High | System Event 7045 |
| PsExec Named Pipe Created | T1021.002 | High | Sysmon Event 17/18 |
| SMB Lateral Movement to Admin Share | T1021.002 | Medium | Sysmon Event 3 |
| Lateral Tool Transfer via SMB | T1570 | Medium | Sysmon Event 11 |
| RDP Connection from Internal Host | T1021.001 | Low | Sysmon Event 3 |
| Logon Type 10 (RDP) from Unusual Source | T1021.001 | Medium | Security Event 4624 |
| WMI Remote Process Creation | T1047 | High | Sysmon Event 1 (wmiprvse.exe parent) |
| WMI Spawning Command Shell | T1047 | High | Sysmon Event 1 |

### Dashboard Panels That Should Show Activity

| Dashboard | Panel | What to Look For |
|---|---|---|
| Endpoint Process Activity | Suspicious Process Creations - LOLBins | wmic.exe, cmd.exe with remote args |
| Endpoint Process Activity | Process Creation by Unusual Parents | wmiprvse.exe spawning cmd.exe/powershell.exe |
| Endpoint Process Activity | New Services Installed | PSEXESVC service creation spike |
| Network Connections | Outbound Connections by Process | PsExec/wmic connections to port 445, 135 |
| Network Connections | Connections to Non-Standard Ports | WMI dynamic port allocations |
| Authentication Overview | Logon Type Distribution | Spike in Type 3 (Network) and Type 10 (RDP) |
| Authentication Overview | Successful Logins After Multiple Failures | If brute-force preceded lateral movement |
| Persistence Mechanisms | New Services Created | PSEXESVC and any dropped services |
| Alert Summary | Recent Critical Alerts | Lateral movement alerts with source/dest context |

---

## Investigation Workflow

### Step 1: Identify the Lateral Movement Method

```spl
(index=sysmon OR index=wineventlog) (Computer="WIN10-PC02" OR ComputerName="WIN10-PC02")
| eval event_type=case(
    EventCode=7045, "Service Installed: ".ServiceName,
    EventCode=1 AND match(ParentImage, "(?i)wmiprvse"), "WMI Child Process: ".Image,
    EventCode=1 AND match(Image, "(?i)psexe"), "PsExec: ".CommandLine,
    EventCode=4624 AND LogonType=10, "RDP Logon from ".IpAddress,
    EventCode=4624 AND LogonType=3, "Network Logon from ".IpAddress,
    1=1, null()
    )
| where isnotnull(event_type)
| table _time, event_type, User, SourceImage, Image, CommandLine
| sort _time
```

### Step 2: Trace Source Host

```spl
index=wineventlog EventCode=4624 ComputerName="WIN10-PC02" LogonType IN (3, 10)
| table _time, TargetUserName, LogonType, IpAddress, WorkstationName
| sort _time
```

### Step 3: Check What Executed on the Target

```spl
index=sysmon EventCode=1 Computer="WIN10-PC02"
| where match(ParentImage, "(?i)(wmiprvse|psexesvc|services|winrshost|wsmprovhost)")
| table _time, User, ParentImage, Image, CommandLine
| sort _time
```

### Step 4: Check for Data Staging or Exfiltration

```spl
index=sysmon EventCode=11 Computer="WIN10-PC02"
| table _time, Image, TargetFilename
| sort _time
```

---

## Containment Recommendations

1. **Isolate both source and target hosts** -- the source is compromised and the target may be as well
2. **Disable the compromised account** and reset its password
3. **Block lateral movement ports** at the host firewall for affected hosts (445, 135, 3389, 5985/5986)
4. **Review all hosts** the compromised account has admin access to -- they are all potential targets
5. **Check for persistence** on the target host (scheduled tasks, services, registry run keys)
6. **Deploy network segmentation** to limit admin share access between workstations (block workstation-to-workstation SMB)
7. **Enforce LAPS** (Local Administrator Password Solution) to prevent credential reuse
8. **Restrict RDP access** via Group Policy to only authorized hosts and accounts
9. **Disable WMI remote access** where not required, or restrict to specific admin accounts

---

## Success Criteria

- [ ] PsExec service creation (Event 7045) detected on target host
- [ ] WMI parent-child process relationship (wmiprvse.exe -> cmd.exe) detected
- [ ] RDP logon (Type 10) from source IP appears in Authentication Overview
- [ ] Network Connections dashboard shows SMB (445) and RPC (135) connections between hosts
- [ ] Unusual Parent process panel flags wmiprvse.exe spawning cmd/powershell
- [ ] Investigation queries correctly trace source IP and account used
- [ ] All cleanup commands execute successfully
