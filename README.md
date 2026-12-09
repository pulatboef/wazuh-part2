# Wazuh Home Lab, Part 2: Telemetry for Investigation, a Second SIEM, and First Custom Rules

**Author:** asil
**Period:** 4–7 December 2026
**Follows:** `wazuh_lab.md` (Part 1: lab design, Wazuh server build, first agents, Sysmon, first detections)
**Status at the end of Part 2:**
- Both Wazuh endpoints collect what an investigation needs.
- The full event archive is on.
- Linux was split from the second SIEM (UpDive) onto its own VM; Windows was checked and has no conflict.
- The first two custom detection rules are written and tested.

> Passwords, tokens and keys are deliberately left out of this document.

---

## Contents

1. [Objective](#1-objective)
2. [How an event reaches the dashboard: four filters](#2-how-an-event-reaches-the-dashboard-four-filters)
3. [Phase A: Full event archive (Wazuh server)](#3-phase-a-full-event-archive-wazuh-server)
4. [Phase B: Windows endpoint telemetry (agent-windows)](#4-phase-b-windows-endpoint-telemetry-agent-windows)
5. [Phase C: Linux command auditing on the original agent-linux (failed)](#5-phase-c-linux-command-auditing-on-the-original-agent-linux-failed)
6. [Phase D: Investigating the cause, a second SIEM agent](#6-phase-d-investigating-the-cause-a-second-siem-agent)
7. [Phase E: One SIEM per Linux VM, building wazuh-linux](#7-phase-e-one-siem-per-linux-vm-building-wazuh-linux)
8. [Phase F: Windows coexistence and Sysmon checks](#8-phase-f-windows-coexistence-and-sysmon-checks)
9. [Phase G: First custom rules](#9-phase-g-first-custom-rules)
10. [Search and query reference](#10-search-and-query-reference)
11. [Lessons learned](#11-lessons-learned)
12. [Lab state at the end of Part 2](#12-lab-state-at-the-end-of-part-2)
13. [Open items](#13-open-items)
14. [Next steps](#14-next-steps)

---

## 1. Objective

Part 1 ended with a working Wazuh server and agents that produced alerts. Part 2 asks a harder question:

> **"If something happens on one of my machines, can I reconstruct what happened, who did it, and how?"**

That needs four things Part 1 didn't have:

1. **Every event stored**, not only the ones that match a rule.
2. Windows **recording** security activity (most Windows auditing is off by default).
3. The right logs **collected**, and important folders **watched in real time**, with *who* made each change.
4. **Command-level visibility on Linux**, meaning every command a user runs.

Along the way, two more pieces of work came up: investigating and resolving a conflict with a second SIEM agent, and writing the first custom detection rules.

---

## 2. How an event reaches the dashboard: four filters

An event must pass **all four** of these filters before it can be searched. This model was the basis for every troubleshooting step in Part 2.

| # | Filter | Question | Fixed in Part 2 by |
|---|---|---|---|
| 1 | **The OS** | Does Windows or Linux write the event at all? | Windows audit policy, PowerShell logging (Phase B); auditd on Linux (Phases C and E) |
| 2 | **The agent** | Is the agent reading that log? | Expanded `windows` and new `linux` group configs (Phases B, C, E) |
| 3 | **The rules** | Does a rule match the event at **level ≥ 3**? | The archive keeps everything (Phase A); custom rules (Phase G) |
| 4 | **The dashboard** | Do the time range and filters include it? | Search skills (§10) |

Before this work, Threat Hunting only showed what passed filter 3: **alerts**, a small subset of activity.

**Telling the two kinds of gap apart:**

| Event in `wazuh-archives-*`? | Alert in `wazuh-alerts-*`? | Meaning | Fix |
|---|---|---|---|
| ✅ | ✅ | Detected | — |
| ✅ | ❌ | **Rule gap**: the event arrived but no rule alerts on it | Write a custom rule |
| ❌ | ❌ | **Collection gap**: the event never arrived | Fix the OS auditing or the agent config |

---

## 3. Phase A: Full event archive (Wazuh server)


**Host:** Wazuh server (`server`, 192.168.211.10)

### 3.1 Why

By default, the manager analyses every event but only **stores** events that match a rule at level 3 or above. Everything else is analysed and then thrown away. For investigations, and for telling rule gaps from collection gaps, every event needs to be kept.

### 3.2 Steps

**1. Turn on JSON archiving in the manager's config:**
```bash
sudo nano /var/ossec/etc/ossec.conf
```
Inside `<global>`, change:
```xml
<logall_json>no</logall_json>
```
to:
```xml
<logall_json>yes</logall_json>
```
Save with `Ctrl+O` → `Enter` → `Ctrl+X`. Leave `<logall>no</logall>` as it is; it's the plain-text version and isn't needed.
![App Screenshot](images/Screenshot%202026-12-04%20172156.png)
![App Screenshot](images/Screenshot%202026-12-04%20172252.png)
**2. Have Filebeat send the archive to the indexer:**
```bash
sudo nano /etc/filebeat/filebeat.yml
```
In the `wazuh` module section:
```yaml
filebeat.modules:
  - module: wazuh
    alerts:
      enabled: true
    archives:
      enabled: true        # was false
```
![App Screenshot](images/Screenshot%202026-12-04%20172456.png)
**3. Restart both services:**
```bash
sudo systemctl restart wazuh-manager filebeat
```
![App Screenshot](images/Screenshot%202026-12-04%20172649.png)
**4. Create the index pattern** in the dashboard:
1. ☰ → **Dashboards Management → Index patterns → Create index pattern**.
2. Name: `wazuh-archives-*`.
3. Time field: `@timestamp`.
4. Create. The new pattern showed 904 fields.
![App Screenshot](images/Screenshot%202026-12-07%20093033.png)
### 3.3 Result

| Index | Contains | Used for |
|---|---|---|
| `wazuh-alerts-*` | Events that matched a rule at level ≥ 3 | Day-to-day monitoring |
| `wazuh-archives-*` | **Every** event the manager received | Investigations; telling rule gaps from collection gaps |

To switch between them: **Threat Hunting → Index pattern** dropdown (top right).

> **Note:** these settings exist **only on the Wazuh server**. An agent's `ossec.conf` has no `<global>` section, and agents don't run Filebeat. (While setting up Linux, these files were opened on the agent by mistake. `/etc/filebeat/filebeat.yml` doesn't exist there, and nothing was changed.)

> **Risk:** disk usage. With Sysmon and auditd running, the archive can grow by several GB a week on the server's 58 GB disk. Index retention still needs to be set (§13).

---

## 4. Phase B: Windows endpoint telemetry (agent-windows)


**Host:** `AGENT-WINDOWS` (Windows Server 2022 Standard Evaluation, 192.168.211.30), Wazuh agent ID **002**, groups `default`, `windows`

All commands were run in **PowerShell (Admin)** on agent-windows unless stated otherwise.

### 4.1 Before starting

Took a VMware snapshot

### 4.2 Windows advanced audit policy

**Why:** most of the Security log's auditing is off by default, so filter 1 was blocking events such as account creation, scheduled tasks and process command lines.

**Step 1: Use the detailed (advanced) audit settings rather than the old basic ones:**
```powershell
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v SCENoApplyLegacyAuditPolicy /t REG_DWORD /d 1 /f
```

**Step 2: Record the full command line in process-creation events (4688):**
```powershell
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

**Step 3: Turn on the audit categories:**
```powershell
$both = "Credential Validation","User Account Management","Logon","Other Logon/Logoff Events",
        "Audit Policy Change","System Integrity","Other Object Access Events","Removable Storage"
$success = "Security Group Management","Process Creation","Logoff","Special Logon",
           "Authentication Policy Change","Security State Change","Security System Extension","Plug and Play Events"
$failure = "Account Lockout","Sensitive Privilege Use"

$both    | % { auditpol /set /subcategory:"$_" /success:enable /failure:enable }
$success | % { auditpol /set /subcategory:"$_" /success:enable }
$failure | % { auditpol /set /subcategory:"$_" /failure:enable }
```
Every line returned `The command was successfully executed.`
![App Screenshot](images/Screenshot%202026-12-07%20092042.png)
**Step 4: Check the result:**
```powershell



PS C:\Users\Administrator> auditpol /get /category:*
System audit policy
Category/Subcategory                      Setting
System
  Security System Extension               Success
  System Integrity                        Success and Failure
  IPsec Driver                            No Auditing
  Other System Events                     Success and Failure
  Security State Change                   Success
Logon/Logoff
  Logon                                   Success and Failure
  Logoff                                  Success
  Account Lockout                         Success and Failure
  IPsec Main Mode                         No Auditing
  IPsec Quick Mode                        No Auditing
  IPsec Extended Mode                     No Auditing
  Special Logon                           Success
  Other Logon/Logoff Events               Success and Failure
  Network Policy Server                   Success and Failure
  User / Device Claims                    No Auditing
  Group Membership                        No Auditing
Object Access
  File System                             No Auditing
  Registry                                No Auditing
  Kernel Object                           No Auditing
  SAM                                     No Auditing
  Certification Services                  No Auditing
  Application Generated                   No Auditing
  Handle Manipulation                     No Auditing
  File Share                              No Auditing
  Filtering Platform Packet Drop          No Auditing
  Filtering Platform Connection           No Auditing
  Other Object Access Events              Success and Failure
  Detailed File Share                     No Auditing
  Removable Storage                       Success and Failure
  Central Policy Staging                  No Auditing
Privilege Use
  Non Sensitive Privilege Use             No Auditing
  Other Privilege Use Events              No Auditing
  Sensitive Privilege Use                 Failure
Detailed Tracking
  Process Creation                        Success
  Process Termination                     No Auditing
  DPAPI Activity                          No Auditing
  RPC Events                              No Auditing
  Plug and Play Events                    Success
  Token Right Adjusted Events             No Auditing
Policy Change
  Audit Policy Change                     Success and Failure
  Authentication Policy Change            Success
  Authorization Policy Change             No Auditing
  MPSSVC Rule-Level Policy Change         No Auditing
  Filtering Platform Policy Change        No Auditing
  Other Policy Change Events              No Auditing
Account Management
  Computer Account Management             Success
  Security Group Management               Success
  Distribution Group Management           No Auditing
  Application Group Management            No Auditing
  Other Account Management Events         No Auditing
  User Account Management                 Success and Failure
DS Access
  Directory Service Access                Success
  Directory Service Changes               No Auditing
  Directory Service Replication           No Auditing
  Detailed Directory Service Replication  No Auditing
Account Logon
  Kerberos Service Ticket Operations      Success
  Other Account Logon Events              No Auditing
  Kerberos Authentication Service         Success
  Credential Validation                   Success and Failure
PS C:\Users\Administrator>
```

**What each setting gives an investigator:**

| Audit setting | Key event IDs | What it answers |
|---|---|---|
| Logon / Special Logon / Other Logon | 4624, 4625, 4648, 4672, 4778/4779 | Who logged on, how (logon type 3 = network, 10 = RDP), and whether as an admin |
| Credential Validation / Account Lockout | 4776, 4740 | Password guessing |
| User Account / Security Group Management | 4720, 4722, 4724, 4726, 4732, 4733 | Accounts created; people added to the Administrators group |
| Process Creation (+ command line) | 4688 | What ran. A backup record if an attacker stops Sysmon |
| Other Object Access | 4698, 4699, 4702 | Scheduled tasks created, deleted or changed |
| Security System Extension | 4697 | Services installed |
| Audit Policy Change / System Integrity | 4719, 1102 | Logging tampered with, or logs cleared |

**Deliberately left off:** *File System* and *Filtering Platform Connection*. Both are very noisy, and Sysmon covers the same ground better. (The Wazuh agent later turned *File System* and *Handle Manipulation* on itself for whodata; see §8.1.)

**Already on by default** on this server, left unchanged: Kerberos Authentication Service, Kerberos Service Ticket Operations, Network Policy Server, Other System Events, Computer Account Management, Directory Service Access.

### 4.3 Mistake: the 60107 flood (Sensitive Privilege Use)

**Symptom:** Threat Hunting showed **725 alerts in 15 minutes**, in bursts of 100–200, almost all **rule 60107, "Failed attempt to perform a privileged operation" (level 4)**.
![App Screenshot](images/Screenshot%202026-12-07%20093114.png)
**Cause:** *Sensitive Privilege Use (Failure)* records Windows event 4673, which normal Windows services trigger constantly. It buried every test result.

**Fix:**
```powershell
auditpol /set /subcategory:"Sensitive Privilege Use" /failure:disable
```
![App Screenshot](images/Screenshot%202026-12-07%20093912.png)
Confirmed with `auditpol /get /subcategory:"Sensitive Privilege Use"` → **No Auditing**.
![App Screenshot](images/Screenshot%202026-12-07%20120531.png)
**Lesson:** turn audit settings on one at a time, and check the alert volume after each one.

### 4.4 PowerShell module logging, the Task Scheduler log, log sizes, time

**Why:**
- Script block logging (4104) was enabled in Part 1.
- Module logging (**4103**) adds *which commands ran and with which parameters*.
- The Task Scheduler log is **off by default**.
- Bigger local logs mean nothing is lost if the agent is offline for a while.

**First attempt, which failed:** the three module-logging lines were pasted together. Two commands merged into `Out-NullNew-Item`, so the registry key was never created, and both `Set-ItemProperty` commands failed with *"Cannot find path … because it does not exist."*
![App Screenshot](images/Screenshot%202026-12-07%20092304.png)
**Working version: paste each line separately:**
```powershell
New-Item "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" -Force
```
```powershell
Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -Name EnableModuleLogging -Value 1
```
```powershell
Set-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" -Name "*" -Value "*"
```
![App Screenshot](images/Screenshot%202026-12-07%20093912.png)
**Task Scheduler log, log sizes and time:**
```powershell
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true      # turn the log on
wevtutil sl Security /ms:524288000                                    # 500 MB
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456        # 256 MB
wevtutil sl Microsoft-Windows-PowerShell/Operational /ms:268435456    # 256 MB

w32tm /resync
w32tm /query /status
```
Time result: synced from `time.windows.com` (stratum 5). Accurate clocks are essential when lining up events from several machines.

**Checking module logging:** opened a new PowerShell window and ran `Get-Process | Select -First 1`. In `wazuh-archives-*`, the search `data.win.system.eventID: 4103` returned **5 events**, showing the commands (`Get-Process`, `Select-Object`, `Out-Default`, `Set-StrictMode`, `PSConsoleHostReadLine`) and their parameters.
![App Screenshot](images/Screenshot%202026-12-07%20093932.png)
![App Screenshot](images/Screenshot%202026-12-07%20094049.png)
### 4.5 Expanded `agent.conf` for the `windows` group

**Where:** Dashboard → ☰ → **Agents management → Groups → windows → Files → agent.conf → Edit**. This replaced the three-log version from Part 1.
![App Screenshot](images/Screenshot%202026-12-07%20092426.png)
```xml
<agent_config os="Windows">

  <!-- ===================== EVENT LOGS ===================== -->

  <!-- Sysmon: processes, network, files, registry, DNS -->
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- Defender: detections, blocks, protection disabled -->
  <localfile>
    <location>Microsoft-Windows-Windows Defender/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- PowerShell 4103 (modules) / 4104 (script blocks) -->
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- Classic PowerShell log: 400/600 catch PowerShell v2 downgrade attacks -->
  <localfile>
    <location>Windows PowerShell</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- Scheduled tasks: persistence -->
  <localfile>
    <location>Microsoft-Windows-TaskScheduler/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- RDP: session logon/reconnect (21/24/25) and incoming connections (1149) -->
  <localfile>
    <location>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- WMI: persistence and remote execution (5857-5861) -->
  <localfile>
    <location>Microsoft-Windows-WMI-Activity/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- Remote PowerShell / WinRM: lateral movement -->
  <localfile>
    <location>Microsoft-Windows-WinRM/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- BITS: often abused for downloads and persistence -->
  <localfile>
    <location>Microsoft-Windows-Bits-Client/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- Firewall: rules added, changed or deleted; firewall turned off -->
  <localfile>
    <location>Microsoft-Windows-Windows Firewall With Advanced Security/Firewall</location>
    <log_format>eventchannel</log_format>
  </localfile>

  <!-- ============ FILE INTEGRITY MONITORING (real time) ============ -->
  <syscheck>
    <!-- Startup folders: persistence. whodata records which user and process made the change -->
    <directories whodata="yes">C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp</directories>
    <directories whodata="yes">C:\Users\Administrator\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup</directories>
    <!-- Common folders for dropping attacker tools -->
    <directories realtime="yes">C:\Users\Public</directories>
    <directories realtime="yes">C:\Users\Administrator\Downloads</directories>
    <!-- hosts file: DNS hijacking -->
    <directories whodata="yes">C:\Windows\System32\drivers\etc</directories>
  </syscheck>

</agent_config>
```

**Design decisions:**
- **Security, System and Application** are already collected by the agent's defaults, so they aren't repeated here (repeating them would create duplicates).
- **Process creation is recorded twice on purpose**, in Sysmon event 1 and Security event 4688. If an attacker stops Sysmon, 4688 still records what ran.
- Some of these logs have few or no built-in Wazuh rules (BITS, WinRM, parts of WMI). Their events appear in the archive rather than as alerts, which makes them candidates for custom rules.
- `whodata` records the user and process behind each change; `realtime` reports changes immediately but without those details.

### 4.6 Applying and checking the config

**1. Save** in the dashboard.

**2. Check the XML** on the Wazuh server:
```bash
sudo /var/ossec/bin/verify-agent-conf
```
Result: `windows/agent.conf: OK`, `default/agent.conf: OK`.
![App Screenshot](images/Screenshot%202026-12-07%20101819.png)

**3. Confirm the agent loaded it** (2–5 minutes later, on agent-windows):
```powershell
Select-String "C:\Program Files (x86)\ossec-agent\ossec.log" -Pattern "Analyzing event log|whodata|realtime" | Select-Object -Last 25
```
![App Screenshot](images/Screenshot%202026-12-07%20092623.png)
Result at 09:25:46:
- **14 event logs** being analysed: 3 defaults (Application, Security, System) plus the 11 above.
- All **5 monitored folders**, with `whodata` or `realtime` as set.
- 09:25:58: *"File integrity monitoring real-time Whodata engine started."*

### 4.7 Test actions

```powershell
# Account creation and group changes
net user labtest "P@ssw0rd!2026" /add
net localgroup administrators labtest /add

# Scheduled task persistence
schtasks /create /tn "LabTest" /tr "C:\Windows\System32\notepad.exe" /sc once /st 23:59 /f

# Startup-folder persistence
"test" | Out-File "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\labtest.txt"

# Cleanup
schtasks /delete /tn "LabTest" /f
Remove-Item "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\labtest.txt"
net user labtest /delete
```
(The test password is a throwaway for a deleted test account.)
![App Screenshot](images/Screenshot%202026-12-07%20092740.png)
### 4.8 Results

Searches used (time range from 09:15; filter `not rule.id: 60107` while the flood was still present):

| Search | Index |
|---|---|
| `data.win.system.eventID: (4720 or 4732 or 4733 or 4726)` | alerts |
| `data.win.system.eventID: (4698 or 4699)` | alerts, then archives |
| `rule.groups: syscheck and syscheck.path: *labtest*` | alerts |
| `agent.name: agent-windows and data.win.system.eventID: 4688 and data.win.eventdata.commandLine: *labtest*` | archives |
| `data.win.system.eventID: 4103` | archives |
![App Screenshot](images/Screenshot%202026-12-07%20094221.png)
![App Screenshot](images/Screenshot%202026-12-07%20094253.png)
![App Screenshot](images/Screenshot%202026-12-07%20094310.png)
![App Screenshot](images/Screenshot%202026-12-07%20094345.png)
![App Screenshot](images/Screenshot%202026-12-07%20094628.png)
![App Screenshot](images/Screenshot%202026-12-07%20094723.png)
| Action | Windows event | Wazuh rule | Level | In alerts? | In archive? |
|---|---|---|---|---|---|
| User created | 4720 | 60109 *User account enabled or created* | 8 | ✅ | ✅ |
| Added to Users | 4732 | 60170 *Users group changed* | 5 | ✅ | ✅ |
| **Added to Administrators** | 4732 | **60154 *Administrators group changed*** | **12** | ✅ | ✅ |
| Removed from groups on deletion | 4733 | 60170 / 60154 | 5 / 12 | ✅ | ✅ |
| User deleted | 4726 | 60111 *User account disabled or deleted* | 8 | ✅ | ✅ |
| Scheduled task created | 4698 | 60228 *A scheduled task was created* | 4 | ✅ | ✅ |
| **Scheduled task deleted** | **4699** | **none** | — | ❌ | ✅ → **rule gap** (closed in Phase G) |
| File added to Startup folder | FIM | 554 *File added to the system* | 5 | ✅ | ✅ |
| File deleted from Startup folder | FIM | 553 *File deleted* | 7 | ✅ | ✅ |
| Process creation + command line | 4688 | 67027 *A process was created* | 3 | ✅ | ✅ (6 hits for `*labtest*`) |
| PowerShell commands | 4103 | none | — | ❌ | ✅ (5 hits) |

**The rule gap, confirmed:** `data.win.system.eventID: 4699` in `wazuh-archives-*` returned 2 events (09:20:26 and 09:27:23) with **no rule ID and no description**. The event was collected, but no rule alerted on it.

### 4.9 Triage notes from Phase B
![App Screenshot](images/Screenshot%202026-12-03%20151951.png)
![App Screenshot](images/Screenshot%202026-12-07%20094628.png)
**Rule 92213 (level 15), "Executable file dropped in folder commonly used by malware":**
- It fired on 3 Dec 15:10:10 (Part 1) and again on **7 Dec 09:38:54**, the exact moment a new PowerShell window was opened for the module-logging test.
- `image`: `C:\Windows\System32\WindowsPowerShell\…`; `targetFilename`: `C:\Users\Administrator\AppData\Loc…` (cut off in the column).
- **Working hypothesis:** a harmless file PowerShell writes when it starts (for example `__PSScriptPolicyTest_*.ps1` in `AppData\Local\Temp`), flagged by a Sysmon file-creation rule.
- **Still open:** the full `targetFilename` is needed to confirm this and to write a tuning rule.

**Other bursts:** with `not rule.id: 60107`, bursts were still visible around 09:20, 09:26 and 09:28. They match the agent restarting after the config change (09:25:46), file monitoring starting up, and the test commands (09:26–09:27). Activity after 09:30 was low: mostly 67027 (process creation, level 3), 60642 (*Software protection service scheduled*) and 91815 (*PowerShell executing process discovery*, caused by the `Get-Process` test).

**Unexplained:** a second **60228** *"A scheduled task was created"* at **09:30:38** that wasn't from the test. Identify it via `data.win.eventdata.taskName`.

---

## 5. Phase C: Linux command auditing on the original agent-linux (failed)


**Host:** original Linux endpoint (hostname `agent`, user `agent`, 192.168.211.20), Wazuh agent **001 `agent-linux`**

### 5.1 What the agent collected before

On the agent:
```bash
sudo grep -E "Analyzing|Monitoring" /var/ossec/logs/ossec.log | tail -20
```
![App Screenshot](images/Screenshot%202026-12-04%20173441.png)

| Collected | Limitation |
|---|---|
| systemd journal | ✅ sshd, sudo, logins, services |
| `/var/log/dpkg.log`, `active-responses.log` | Package installs only |
| `netstat -tulpn`, `last -n 20` | Open ports and recent logins, polled periodically |
| File monitoring on `/etc`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/boot` | **Scheduled** (about every 12 hours), no "who" |
| **Commands users run** | ❌ **Not recorded** |
| **SSH keys, cron, systemd units** | ❌ Not monitored in real time |

### 5.2 Steps taken

**1. Snapshot**

**2. Install auditd and add command rules:**
```bash
sudo apt -y install auditd audispd-plugins

sudo tee /etc/audit/rules.d/wazuh.rules > /dev/null <<'EOF'
# Commands run by real users (including through sudo)
-a exit,always -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
-a exit,always -F arch=b32 -S execve -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
EOF

sudo augenrules --load
sudo auditctl -l
```
![App Screenshot](images/Screenshot%202026-12-07%20101044.png)
![App Screenshot](images/Screenshot%202026-12-07%20101144.png)
- `audit-wazuh-c` is a key Wazuh already recognises as "command", so these events become *Audit: Command* alerts without writing any rules.
- `auid>=1000` limits recording to commands typed by real users (whose login ID is preserved through `sudo`), not every process started by background services.
- `auditctl -l` listed both rules. (The `augenrules` output already showed `pid 1346` as the kernel's registered audit receiver, which turned out to matter; see §5.4.)

**3. Create the SSH folders so they can be monitored:**
```bash
mkdir -p ~/.ssh && sudo mkdir -p /root/.ssh
```
![App Screenshot](images/Screenshot%202026-12-07%20101744.png)
**4. Create the `linux` group:** Dashboard → Agents management → Groups → **Add new group** → `linux`. Edit its `agent.conf` (the final version is in §7.4; at this point the home path was `/home/agent/.ssh`), then **Manage agents** → add `001 - agent-linux` → **Apply changes**.

**5. Check:**
```bash
sudo /var/ossec/bin/verify-agent-conf                                    # server: linux/windows/default OK
sudo grep -E "audit.log|whodata|Analyzing" /var/ossec/logs/ossec.log | tail -15   # agent
```
![App Screenshot](images/Screenshot%202026-12-07%20101819.png)
![App Screenshot](images/Screenshot%202026-12-07%20101744.png)
At 10:17:14, the agent was analysing `/var/log/audit/audit.log` and monitoring 11 paths with `whodata`.

**6. Test:**
```bash
sudo cat /etc/shadow > /dev/null
whoami; id; uname -a
echo "ssh-ed25519 AAAATESTKEY lab@test" >> ~/.ssh/authorized_keys
(crontab -l 2>/dev/null; echo "* * * * * /bin/true # labtest") | crontab -
sudo useradd labtest
sudo userdel labtest; crontab -r; sed -i '/AAAATESTKEY/d' ~/.ssh/authorized_keys
```
![App Screenshot](images/Screenshot%202026-12-07%20102614.png)
### 5.3 Results

| Search | Result |
|---|---|
| `rule.groups: syscheck` | ✅ 9 alerts (550/553/554) |
| `rule.groups: adduser or rule.groups: authentication_success` | ✅ 5902 new user, 5901 new group, 5903 deleted, 5501 PAM sessions |
| `rule.groups: audit` (alerts) | ❌ **nothing** |
| `rule.groups: audit` (archive) | ❌ nothing, **but this search is invalid there**: events that matched no rule have no `rule.groups` field |

> **Search lesson:** to check whether an event *arrived* in the archive, search by its **source** (`location: "/var/log/audit/audit.log"`), not by rule fields.

### 5.4 Troubleshooting (chronological)

**Step 1: Is auditd recording anything?**
```bash
sudo ausearch -k audit-wazuh-c -i | tail -20                                  # <no matches>
sudo grep audit-wazuh-c /var/log/audit/audit.log | tail -2 | cat -A | cut -c1-400   # nothing
```
→ auditd never recorded the commands. The problem was at **filter 1**, not in Wazuh.

**Step 2: Wrong hypothesis.** I suspected Ubuntu 24.04's default **ENRICHED** audit log format was confusing Wazuh's decoder, and suggested switching to RAW:
```bash
sudo sed -i 's/^log_format = .*/log_format = RAW/' /etc/audit/auditd.conf
sudo service auditd restart
```
The evidence from step 1 already contradicted this (no events existed to decode). The RAW change is harmless and was kept.
![App Screenshot](images/Screenshot%202026-12-07%20102830.png)
**Step 3: auditd restart failed.**
```
Job for auditd.service failed because the control process exited with error code.
```
auditd was now stopped completely, which also broke whodata (it depends on auditd).

**Step 4: Gather evidence before changing anything else:**
```bash
sudo systemctl status auditd --no-pager | head -15
sudo journalctl -u auditd --no-pager -n 30
sudo auditctl -s
sudo auditctl -l
sudo ls -l /var/log/audit/
sudo tail -3 /var/log/audit/audit.log
sudo ls -l /etc/audit/rules.d/ /etc/audit/plugins.d/
sudo cat /etc/audit/rules.d/audit.rules
cat /proc/self/loginuid; id -u
```
![App Screenshot](images/Screenshot%202026-12-07%20103217.png)
![App Screenshot](images/Screenshot%202026-12-07%20103257.png)
![App Screenshot](images/Screenshot%202026-12-07%20103340.png)
| Evidence | Meaning |
|---|---|
| journal: `Error setting audit daemon pid (File exists)` → `Unable to set audit pid, exiting`, repeated until `Start request repeated too quickly` | Something else already held the kernel's audit receiver |
| `auditctl -s` → `pid 1346` | Same PID seen in the `augenrules` output at install time |
| `audit.log` only **3.4 KB**, containing just `DAEMON_START` / `DAEMON_ABORT` | No events had ever been written |
| `auditctl -l` | Both execve rules still loaded |
| `rules.d/audit.rules` | Ubuntu default (`-D`, `-b 8192`, `--backlog_wait_time 60000`, `-f 1`); nothing overriding |
| `plugins.d/` | **No `af_wazuh.conf`**; journal said *"No plugins found"* |
| `loginuid` / `id -u` | `1000` / `1000` (printed together as `10001000`), so the `auid>=1000` condition matched |

**Step 5: Reboot** to free the kernel's audit receiver:
```bash
sudo reboot
```

**Step 6: Checks after the reboot:**
```bash
sudo systemctl status auditd --no-pager | grep Active      # active (running)
sudo auditctl -s | grep pid; pidof auditd                   # 1275 / 1275: auditd now owns it
sudo auditctl -l
sudo ls /etc/audit/plugins.d/                               # af_wazuh.conf now present
sudo grep -iE "whodata|who-data|audit" /var/ossec/logs/ossec.log | tail -15
whoami; id
sudo ausearch -k audit-wazuh-c -i | tail -10
```
![App Screenshot](images/Screenshot%202026-12-07%20104742.png)
![App Screenshot](images/Screenshot%202026-12-07%20104826.png)
![App Screenshot](images/Screenshot%202026-12-07%20104900.png)
![App Screenshot](images/Screenshot%202026-12-07%20104918.png)
**What it showed:**
- The Wazuh agent wrote `af_wazuh.conf`, restarted auditd and started whodata (10:46:25–27).
- At **10:46:29**: **12 × `WARNING: (6911): Detected Audit rules manipulation: Audit rules removed.`**
- `auditctl -l` showed **someone else's rules** (keys `identity`, `network`, `systemd`, `binaries`, `exec`, `modules`), plus `-a never,exit -S all -F pid=1119`, which excludes process 1119 from auditing.
- `ausearch` showed what removed our rules:
  ```
  proctitle=/opt/updive/beats/auditbeat/auditbeat -c /etc/updive/auditbeat.yml ...
  SYSCALL ... pid=1119 auid=unset uid=root ... exe=/opt/updive/beats/auditbeat/auditbeat
  CONFIG_CHANGE ... op=remove_rule key=audit-wazuh-c list=exit res=yes
  ```

→ A program at **`/opt/updive/beats/auditbeat/auditbeat`**, running as root, was removing the Wazuh command rules and replacing them with its own.

---

## 6. Phase D: Investigating the cause, a second SIEM agent

### 6.1 Approach

An unknown program running as root, removing audit rules and excluding itself from auditing, was treated as a **potential incident** until proven otherwise:
- Snapshot first (`updive-found`) to preserve the evidence.
- Read-only investigation.
- No killing or uninstalling until the cause was known.

### 6.2 Investigation commands (agent-linux)

```bash
# What is it, and how does it start?
systemctl list-units --all --no-pager | grep -iE "updive|beat"
ls -la --time-style=full-iso /opt/updive /etc/updive
sudo find /opt/updive /etc/updive -maxdepth 2 -printf '%TY-%Tm-%Td %TH:%TM  %u  %p\n' | sort | head -30

# How did it get here?
grep -i updive /var/log/apt/history.log /var/log/dpkg.log
dpkg -S /opt/updive 2>&1 | head -3
sudo journalctl --no-pager | grep -iE "updive|auditbeat" | head -20

# Where is it sending data?
sudo ss -tnp | grep -i auditbeat
sudo grep -nA8 -E "^output|hosts:" /etc/updive/auditbeat.yml
```

![App Screenshot](images/Screenshot%202026-12-07%20105246.png)
![App Screenshot](images/Screenshot%202026-12-07%20105343.png)
![App Screenshot](images/Screenshot%202026-12-07%20105420.png)
![App Screenshot](images/Screenshot%202026-12-07%20105456.png)
And on the Wazuh server, to check whether it was also there:
```bash
ls -la /opt/updive /etc/updive 2>&1          # No such file or directory
```
![App Screenshot](images/Screenshot%202026-12-07%20105629.png)
### 6.3 Timeline reconstructed

| Time (4 Dec 2026) | Event | Source |
|---|---|---|
| 12:19–12:21 | `sudo nano updive-enroll.conf` | journal (sudo) |
| 12:37:44 | `install -D -m 0600 /dev/stdin /etc/updive/updive-enroll.conf`; `dpkg -i updive-agent.deb` (first attempt) | journal |
| 12:38:20 | Same again (second attempt) | journal, dpkg.log |
| 12:38:20–30 | `updive-agent 2.2.1` installed → `/opt/updive` | dpkg.log, `dpkg -S` |
| 12:38:24 | `updive-helper.service` started; *"UpDive agent 2.2.1 starting (protocol v2)"* | journal |
| 12:38:24 | **WARNING:** *UPDIVE_URL uses plain http: the enrollment token and agent credential travel unencrypted* | journal |
| 12:38:24 | *Default auditbeat config written (agent_id 5, logstash 192.168.24.12)* | journal |
| 12:38:24 | Auditbeat and Filebeat services started | systemd |
| 12:39 | `cat /etc/updive/updive-enroll.conf` (×3) | journal (sudo) |
| 7 Dec 10:46:29 | Auditbeat (pid 1119) removes the `audit-wazuh-c` rules | ausearch |

Running services: `updive-auditbeat`, `updive-filebeat`, `updive-heartbeat`, `updive-helper`, `updive-metricbeat`.
Output (`auditbeat.yml` lines 99–104): `output.logstash`, `hosts: ["192.168.24.12:5045"]`, **`ssl.enabled: false`**.
`ss -tnp`: no open connection at the time of checking.

### 6.4 Explanation

**UpDive** is a custom SIEM, reached over VPN. Its agent had been installed on **both endpoints** (agent-linux and agent-windows) on 4 Dec, to compare the two SIEMs. The Wazuh server itself has no UpDive components.

**Root cause of the Linux failure:** the Linux kernel audit system has **one rule set and one registered receiver**.
- **Before the reboot:** Auditbeat held the receiver slot (`pid 1346`), so auditd couldn't start (`File exists`) and nothing was written to `audit.log`.
- **After the reboot:** auditd registered first, but Auditbeat **deletes all existing rules when it starts** and loads its own.
- Wazuh's whodata kept re-adding its rules and Auditbeat kept removing them. Whichever started last decided what was recorded.

**Security notes on UpDive (acceptable only in a lab):**
- Enrollment over plain HTTP, so the token and credentials travel unencrypted.
- Logstash output without TLS (`ssl.enabled: false`), so audit data, including command lines that can contain secrets, is unencrypted inside each network (the VPN only protects it between sites).

### 6.5 Decision

**One SIEM per Linux VM.** The original VM stays with UpDive only; a new, clean VM is built for Wazuh. The same test actions can be run on both to compare them.

---

## 7. Phase E: One SIEM per Linux VM, building wazuh-linux

### 7.1 Removing Wazuh from the original VM (now UpDive only)



On the original VM (hostname left as `agent`):
```bash
# Remove the Wazuh agent
sudo systemctl stop wazuh-agent
sudo apt -y purge wazuh-agent                  # removed wazuh-agent 4.14.11-1
sudo rm -rf /var/ossec

# Remove the auditd setup added in Phase C, so Auditbeat is the only owner again
sudo rm -f /etc/audit/rules.d/wazuh.rules /etc/audit/plugins.d/af_wazuh.conf
sudo apt -y purge auditd audispd-plugins

sudo reboot
```
![App Screenshot](images/Screenshot%202026-12-07%20110730.png)
After the reboot: `systemctl is-active updive-auditbeat` → `active`, and `pidof auditbeat` → `1099`. (`auditctl` no longer exists because auditd was removed, which is expected.)
![App Screenshot](images/Screenshot%202026-12-07%20110902.png)
### 7.2 Removing the old agent's data from Wazuh

**1. Remove agent 001 from the manager:**
```bash
sudo /var/ossec/bin/manage_agents -r 001       # Confirm deleting it? y → Agent '001' removed.
sudo /var/ossec/bin/agent_control -l
```
![App Screenshot](images/Screenshot%202026-12-07%20110911.png)
![App Screenshot](images/Screenshot%202026-12-07%20113202.png)
Remaining: `000 server (server) Active/Local`, `002 agent-windows Active`.

**2. Delete its stored data.** Dashboard → ☰ → **Indexer management → Dev Tools**:
```
POST wazuh-alerts-*/_delete_by_query
{ "query": { "match_phrase": { "agent.name": "agent-linux" } } }
```
![App Screenshot](images/Screenshot%202026-12-07%20113340.png)
→ `"deleted": 716`
```
POST wazuh-archives-*/_delete_by_query
{ "query": { "match_phrase": { "agent.name": "agent-linux" } } }
```
![App Screenshot](images/Screenshot%202026-12-07%20113357.png)
→ `"deleted": 2905`

This can't be undone; the Phase C findings are kept in this document instead.

### 7.3 Building the new VM

| Setting | Value |
|---|---|
| VMware VM | new, from the Ubuntu Server 24.04 ISO (clean install, no UpDive) |
| Hostname / user | `wazuh` / `wazuh` |
| IP | **192.168.211.21**/24, gateway 192.168.211.2 (`ens32`) |
| Resources | 2 GB RAM, 1 vCPU, 20 GB disk, NAT |
![App Screenshot](images/Screenshot%202026-12-07%20112741.png)
**Prepare the OS** (SSH as `wazuh@192.168.211.21`):
```bash
sudo apt update && sudo apt -y upgrade
sudo apt -y install open-vm-tools curl chrony          # chrony replaced systemd-timesyncd
sudo timedatectl set-timezone Asia/Tashkent
sudo sed -i 's/^Prompt=.*/Prompt=never/' /etc/update-manager/release-upgrades

timedatectl | grep synchronized                         # System clock synchronized: yes
nc -zv 192.168.211.10 1514                              # succeeded
nc -zv 192.168.211.10 1515                              # succeeded
ls /opt/updive 2>&1                                     # No such file or directory
```

![App Screenshot](images/Screenshot%202026-12-07%20113442.png)
![App Screenshot](images/Screenshot%202026-12-07%20113527.png)


**Install auditd:**
```bash
sudo apt -y install auditd audispd-plugins

sudo tee /etc/audit/rules.d/wazuh.rules > /dev/null <<'EOF'
-a exit,always -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
-a exit,always -F arch=b32 -S execve -F auid>=1000 -F auid!=4294967295 -k audit-wazuh-c
EOF

sudo sed -i 's/^log_format = .*/log_format = RAW/' /etc/audit/auditd.conf
sudo augenrules --load
sudo service auditd restart

sudo auditctl -l                          # 2 rules (shown as auid!=-1)
sudo auditctl -s | grep pid; pidof auditd # 11092 / 11092 ✅
mkdir -p ~/.ssh && sudo mkdir -p /root/.ssh
```
![App Screenshot](images/Screenshot%202026-12-07%20113606.png)
![App Screenshot](images/Screenshot%202026-12-07%20113614.png)
![App Screenshot](images/Screenshot%202026-12-07%20113651.png)
![App Screenshot](images/Screenshot%202026-12-07%20113721.png)
### 7.4 Final `linux` group `agent.conf`

The username on the new VM is `wazuh`, so the home path was changed from `/home/agent/.ssh` to **`/home/wazuh/.ssh`**:

```xml
<agent_config os="Linux">
  <!-- auditd: every command a user runs -->
  <localfile>
    <log_format>audit</log_format>
    <location>/var/log/audit/audit.log</location>
  </localfile>
  <!-- Real-time file monitoring of persistence locations. whodata records who made the change and with which process -->
  <syscheck>
    <directories whodata="yes">/root/.ssh</directories>
    <directories whodata="yes">/home/wazuh/.ssh</directories>
    <directories whodata="yes">/etc/ssh</directories>
    <directories whodata="yes">/etc/sudoers.d</directories>
    <directories whodata="yes">/etc/cron.d</directories>
    <directories whodata="yes">/var/spool/cron/crontabs</directories>
    <directories whodata="yes">/etc/systemd/system</directories>
    <directories whodata="yes">/etc/passwd,/etc/shadow,/etc/group,/etc/sudoers</directories>
  </syscheck>
</agent_config>
```
![App Screenshot](images/Screenshot%202026-12-07%20113835.png)
`sudo /var/ossec/bin/verify-agent-conf` on the server → `linux`, `windows`, `default`: **OK**.

Not added: `/var/log/auth.log`. On Ubuntu 24.04 the systemd journal (already collected) contains the same sshd and sudo entries.

### 7.5 Enrolling the agent

Dashboard → **Agents management → Summary → Deploy new agent**:

| Field | Value |
|---|---|
| Package | Linux → DEB amd64 |
| Server address | `192.168.211.10` |
| Agent name | **`wazuh-linux`** (not `wazuh`, to avoid confusion with the server, which appears as agent 000) |
| Group | **`linux`** |
![App Screenshot](images/Screenshot%202026-12-07%20114059.png)
![App Screenshot](images/Screenshot%202026-12-07%20114112.png)
Generated command, run on the VM:
```bash
wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.11-1_amd64.deb && \
sudo WAZUH_MANAGER='192.168.211.10' WAZUH_AGENT_GROUP='linux' WAZUH_AGENT_NAME='wazuh-linux' \
dpkg -i ./wazuh-agent_4.14.11-1_amd64.deb

sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
sudo systemctl status wazuh-agent --no-pager | grep Active     # active (running) since 11:42:01
```
![App Screenshot](images/Screenshot%202026-12-07%20114212.png)

Dashboard agent list:

| ID | Name | IP | Groups | OS | Status |
|---|---|---|---|---|---|
| 002 | agent-windows | 192.168.211.30 | default, windows | Windows Server 2022 Standard Evaluation 10.0.20348.587 | active |
| 003 | **wazuh-linux** | 192.168.211.21 | linux | Ubuntu 24.04.5 LTS | active |
![App Screenshot](images/Screenshot%202026-12-07%20114316.png)
Agent IDs aren't reused: the new agent got **003**, not 001.

### 7.6 Health checks

```bash
sudo grep -E "audit.log|whodata" /var/ossec/logs/ossec.log | tail -15
sudo grep -i "manipulation" /var/ossec/logs/ossec.log
sudo auditctl -l | grep -c wazuh_fim
sudo auditctl -s | grep pid; pidof auditd
sudo ls /etc/audit/plugins.d/ | grep af_wazuh
```
![App Screenshot](images/Screenshot%202026-12-07%20114409.png)
| Check | Result |
|---|---|
| `audit.log` analysed | ✅ 11:41:58 |
| 11 paths monitored with `whodata`, including `/home/wazuh/.ssh` | ✅ 11:42:39 |
| "Rules manipulation" warnings | ✅ none |
| `wazuh_fim` audit rules | ✅ 11 |
| auditd owns the kernel audit receiver | ✅ 13514 = 13514 |
| `af_wazuh.conf` | ✅ present |

Note: *"Log file '/var/log/audit/audit.log' is duplicated."* The agent installer added `audit.log` to its local `ossec.conf` (auditd was already installed), and the group adds it again. The file is read only once, so this is harmless. The group entry is kept so any future Linux agent gets it too.

### 7.7 Test and results

```bash
whoami; id; uname -a
sudo cat /etc/shadow > /dev/null
sudo ausearch -k audit-wazuh-c -i | tail -5          # records show auid=wazuh ✅

echo "ssh-ed25519 AAAATESTKEY lab@test" >> ~/.ssh/authorized_keys
(crontab -l 2>/dev/null; echo "* * * * * /bin/true # labtest") | crontab -
sudo useradd labtest
sudo userdel labtest
crontab -r
sed -i '/AAAATESTKEY/d' ~/.ssh/authorized_keys
```
![App Screenshot](images/Screenshot%202026-12-07%20114523.png)
Threat Hunting, `agent.name: wazuh-linux`, `wazuh-alerts-*`:

| Search | Columns added | Result |
|---|---|---|
| `rule.groups: audit` | `data.audit.command`, `data.audit.exe` | ✅ **81** alerts. **80792 *Audit: Command*** for `sed`, `crontab`, `userdel` (×6+)… and **80705 *Auditd: Configuration changed*** ×3 |
| `rule.groups: syscheck` | `syscheck.path`, `syscheck.event`, `syscheck.audit.user.name`, `syscheck.audit.process.name` | ✅ 12 alerts (see below) |
| `rule.groups: adduser` | — | ✅ user created and deleted |

![App Screenshot](images/Screenshot%202026-12-07%20114834.png)
![App Screenshot](images/Screenshot%202026-12-07%20114948.png)
![App Screenshot](images/Screenshot%202026-12-07%20115005.png)

File-monitoring details:

| Time | Rule | Path | Event | User | Process |
|---|---|---|---|---|---|
| 11:45:00.69–.70 | 550 | `/etc/passwd`, `/etc/group`, `/etc/shadow` | modified | root | `/usr/sbin/use…` (useradd) |
| 11:45:00.70–.71 | **517** ×3 | — | — | — | — |
| 11:45:11.145 | 553 | `/var/spool/cr…` (crontab) | deleted | **wazuh** | **`/usr/bin/cront…`** |
| 11:45:11.30 | 550 | `/etc/group`, `/etc/passwd`, `/etc/shadow` | modified | root | **`/var/ossec/bi…`** ⚠️ |
| 11:45:16.704 | 550 | `/home/wazuh/…` (`authorized_keys`) | modified | **wazuh** | **`/usr/bin/sed`** |

✅ whodata works: SSH-key and cron changes are attributed to the right user and program.

⚠️ **Caveat on whodata attribution:** the 11:45:11 changes to passwd, shadow and group (made by `userdel`) were attributed to **root / the Wazuh agent's own program**. They coincide with the 80705 (*Auditd configuration changed*) and 517 alerts. The likely cause is Wazuh's whodata engine reloading its audit rules and re-checking the files itself. **Don't treat the "who" field as conclusive when 80705/517 alerts appear around the same time.**

**Volume:** 411 alerts in about 4 minutes, mostly 80792 (level 3). A single `userdel` produced 6+ command alerts. Use `not rule.id: 80792` when looking for anything else.

Snapshot: `wazuh-enrolled` (still to take; see §13).

---

## 8. Phase F: Windows coexistence and Sysmon checks

### 8.1 Does the same conflict exist on Windows?

**Reasoning:**
- On Linux, both agents needed **one exclusive receiver**, the kernel's audit system.
- Windows has no equivalent for event logs: any number of programs can **read** the same logs at once, so reading them isn't a conflict.
- The risk on Windows is **shared, machine-wide settings**, where whichever program writes last wins: the audit policy, Sysmon (one driver and one config per machine), and the PowerShell logging registry keys.

**Checks (PowerShell Admin, read-only):**
```powershell
Get-Service | Where-Object { $_.Name -match "updive|beat|sysmon|wazuh" } |
  Format-Table Name, Status, StartType, DisplayName -AutoSize

auditpol /get /subcategory:"Process Creation","Logon","Other Object Access Events","User Account Management","Sensitive Privilege Use"
auditpol /get /subcategory:"File System","Handle Manipulation"

Select-String "C:\Program Files (x86)\ossec-agent\ossec.log" -Pattern "whodata|who-data|audit policy|SACL" | Select-Object -Last 10

Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging","HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -ErrorAction SilentlyContinue |
  Select-Object PSPath, EnableScriptBlockLogging, EnableModuleLogging
```
![App Screenshot](images/Screenshot%202026-12-07%20120449.png)
![App Screenshot](images/Screenshot%202026-12-07%20120559.png)
Dashboard: `rule.groups: syscheck and syscheck.path: *labtest*` (agent-windows) with the whodata columns.
![App Screenshot](images/Screenshot%202026-12-07%20120645.png)
| Shared setting | Result |
|---|---|
| Services | **One `Sysmon64`** (ours). UpDive: `UpDive-audit`, `-file`, `-heartbeat`, `-helper-agent`, `-metric`, **`-winlog`** (Winlogbeat reads the same logs). `WazuhSvc` running. (`vmicheartbeat` is an unrelated, stopped Hyper-V service.) |
| Audit policy | Our baseline intact; Sensitive Privilege Use = **No Auditing** |
| whodata prerequisites | File System and Handle Manipulation = **Success** (turned on by the Wazuh agent for whodata) |
| whodata engine | *"Real-time Whodata engine started"* (09:25:58), no errors |
| PowerShell logging | ScriptBlockLogging = 1, ModuleLogging = 1 |
| whodata in practice | Startup-folder test: user **Administrator**, process `C:\Windows\…` ✅ |

### 8.2 Verifying the Sysmon configuration

**First attempts, inconclusive:**
- `Sysmon64.exe -c | Select-Object -First 15` stopped at `Current configuration:`.
- `Sysmon64.exe -c | Select-String "Config file|Config hash"` returned **nothing**.
![App Screenshot](images/Screenshot%202026-12-07%20120913.png)
Sysmon writes its console output in a character encoding that PowerShell doesn't split into searchable lines, so filtering it doesn't work.

**Method that works: read the registry and compare hashes:**
```powershell
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters" |
  Select-Object ConfigFile, ConfigHash, HashingAlgorithm

Get-FileHash C:\Tools\Sysmon\sysmonconfig.xml -Algorithm SHA256
```
![App Screenshot](images/Screenshot%202026-12-07%20121022.png)
| Source | Value |
|---|---|
| Registry `ConfigFile` | `C:\Tools\Sysmon\sysmonconfig.xml` |
| Registry `ConfigHash` | `SHA256=055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162` |
| `Get-FileHash` of the file | `055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162` ✅ **match** |

**Config change history (Sysmon event 16):**
```powershell
Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=16 } -ErrorAction SilentlyContinue |
  Select-Object TimeCreated, Message | Format-List
```
Exactly **one** event: 3 Dec 2026 14:45:15 (09:45 UTC), the original install, with the same file and hash.

✅ **Sysmon has never been changed by UpDive. agent-windows has no conflict.**

### 8.3 Absence of evidence

That original event 16 does **not** exist in Wazuh, in either alerts or the archive:
- Sysmon was installed at **14:45** on 3 Dec.
- The agent only started reading the Sysmon log at about **15:08** that day.
- The archive was only turned on on **4 Dec**.
- The agent sends only events created after it starts reading a log; it doesn't go back for older ones.
![App Screenshot](images/Screenshot%202026-12-07%20121149.png)
> **No result in the SIEM doesn't mean it didn't happen. It may have happened before collection started.**

### 8.4 Tripwire test: does a Sysmon config change reach Wazuh?

```powershell
C:\Tools\Sysmon\Sysmon64.exe -c C:\Tools\Sysmon\sysmonconfig.xml
```
![App Screenshot](images/Screenshot%202026-12-07%20121444.png)
Output: *Loading configuration file with schema version 4.50 … Configuration file validated. Configuration updated.*

Search: `agent.name: agent-windows and data.win.system.eventID: 16`
![App Screenshot](images/Screenshot%202026-12-07%20121435.png)
| Index | Result |
|---|---|
| `wazuh-alerts-*` | ❌ nothing |
| `wazuh-archives-*` | ✅ 12:14:18 (the test) and 09:12:21 |

→ **Second rule gap**: Sysmon config changes are collected but never alerted on (closed in Phase G).

**Event IDs are only unique within a log:** the 09:12:21 result wasn't from Sysmon. The local Sysmon log only had the 3 Dec event 16, so it was most likely **System** event 16 (`Kernel-General`), which Windows writes routinely after boot. **Always include the log (`data.win.system.channel`) when searching by event ID.**

### 8.5 Built-in tripwires on Windows

- Any change to the audit policy produces **Windows event 4719**, because *Audit Policy Change* auditing is on.
- Any change to the Sysmon config produces **Sysmon event 16**, now alerted on by rule **100101** (Phase G).

If a second agent (or an attacker) ever changes either setting, Wazuh records it.

---

## 9. Phase G: First custom rules

**Host:** Wazuh server

### 9.1 The two gaps

| Event | In archive? | Built-in rule | Why it matters |
|---|---|---|---|
| Security **4699** (scheduled task deleted) | ✅ | none | Attackers delete tasks to clean up after using them |
| Sysmon **16** (Sysmon config changed) | ✅ | **61644, level 0** (so never shown as an alert) | Attackers weaken monitoring before acting |

### 9.2 First attempt: `wazuh-logtest` (didn't work)

**Mistake 1:** the example of logtest's *output* in my instructions was pasted as *input*. Logtest treated each line as a log line: `No decoder matched`. (The fault was in how the instructions were formatted.)

**Mistake 2, a real tool limitation:** the real events were then copied from the archive (*Threat Hunting → wazuh-archives-\* → expand → Table tab → `full_log`*) and pasted:
```bash
sudo /var/ossec/bin/wazuh-logtest
```
Result for both the 4699 and Sysmon 16 events:
- Phase 2 decoder: **`json`**, not `windows_eventchannel`.
- **No Phase 3** at all: no rule was evaluated.
![App Screenshot](images/Screenshot%202026-12-07%20122226.png)
![App Screenshot](images/Screenshot%202026-12-07%20122241.png)
![App Screenshot](images/Screenshot%202026-12-07%20122854.png)
**Why:** the agent tags Windows events as coming from **`EventChannel`**, and Wazuh's Windows rules only apply to events with that tag. A line pasted into logtest has no such tag, so it falls through to the generic JSON decoder.

> **Lesson:** `wazuh-logtest` is the right tool for Linux and other text logs, **but it can't reproduce Windows events.** Test Windows rules with real events instead.

### 9.3 Finding the parent rules by reading the ruleset

**The rule-tree principle:** a custom rule must attach (`<if_sid>`) to the **deepest level-0 rule the event already reaches**. If it attaches higher up, Wazuh follows the more specific built-in branch first and never evaluates the custom rule.

**4699.** The related built-in rule 60228 (4698, *scheduled task created*) already alerts, and 4699 follows the same branch, so 60228's own parent is the right parent:
```bash
sudo grep -rn -A8 'id="60228"' /var/ossec/ruleset/rules/
```
```xml
<!-- /var/ossec/ruleset/rules/0580-win-security_rules.xml:1325 -->
<rule id="60228" level="4">
  <if_sid>60103</if_sid>                         <!-- ← parent -->
  <field name="win.system.eventID">^4698$</field>
  <description>A scheduled task was created</description>
  ...
```
![App Screenshot](images/Screenshot%202026-12-07%20123222.png)
Check that nothing else already handles 4699:
```bash
sudo grep -rn '4699' /var/ossec/ruleset/rules/
```
![App Screenshot](images/Screenshot%202026-12-07%20124201.png)
Only result: `0392-fortimail_rules.xml: <rule id="44699">`, a FortiMail rule whose ID happens to contain "4699". No conflict, so the parent is **60103**.

**Sysmon 16.** A first attempt used `grep -rl … | head -1`, which picked the base file (`0575-win-base_rules.xml`) where events are first sorted by log, and found nothing. The search that worked:
```bash
# 1. The Sysmon log group in the base file
sudo grep -n -B2 -A4 'Sysmon' /var/ossec/ruleset/rules/0575-win-base_rules.xml
#    → rule 60004 (level 0), if_sid 60000, channel ^Microsoft-Windows-Sysmon/Operational$

# 2. All Sysmon rule files
sudo grep -rli 'sysmon' /var/ossec/ruleset/rules/
#    → 0330-sysmon_rules, 0595-win-sysmon_rules, 0800/0810/0820/0830/0860/0870-sysmon_id_*, 0945, 0950 …

# 3. Any rule for event ID 16, in any file
sudo grep -rn -B4 -A3 'eventID">\^16\$' /var/ossec/ruleset/rules/
```
![App Screenshot](images/Screenshot%202026-12-07%20123736.png)
Result:
```xml
<!-- /var/ossec/ruleset/rules/0595-win-sysmon_rules.xml:158 -->
<rule id="61644" level="0">
  <if_sid>61600</if_sid>
  <field name="win.system.eventID">^16$</field>
  <description>Sysmon - Event 16: Sysmon configuration changed using file $(win.eventdata.configuration)</description>
  <group>sysmon_event_16,</group>
</rule>
```
(The other match, 60674 in `0585-win-application_rules.xml`, is an unrelated Application-log event 16.) So the parent is **61644**.

**How each event is routed through the rules:**
```
4699:       60000 (Windows) → 60103 → 100100 (new)
Sysmon 16:  60000 (Windows) → 60004 (Sysmon log) → 61600 → 61644 (level 0) → 100101 (new)
```

### 9.4 The rules

```bash
sudo nano /var/ossec/etc/rules/local_rules.xml
```
Added below Wazuh's example group (`100001`):
```xml
<group name="local,windows,">

  <!-- Gap 1: scheduled task deleted (often attackers cleaning up after using a task) -->
  <rule id="100100" level="8">
    <if_sid>60103</if_sid>
    <field name="win.system.eventID">^4699$</field>
    <description>Scheduled task deleted: $(win.eventdata.taskName) by $(win.eventdata.subjectUserName)</description>
    <mitre>
      <id>T1053.005</id>
      <id>T1070</id>
    </mitre>
  </rule>

  <!-- Gap 2: Sysmon configuration changed (attackers weakening monitoring) -->
  <rule id="100101" level="12">
    <if_sid>61644</if_sid>
    <description>Sysmon configuration changed: $(win.eventdata.configuration)</description>
    <mitre>
      <id>T1562.001</id>
    </mitre>
  </rule>

</group>
```
![App Screenshot](images/Screenshot%202026-12-07%20124123.png)
**Rule-writing notes:**
- Custom rule IDs: **100000–120000**.
- Field names in rules have **no `data.` prefix** (`win.system.eventID`, not `data.win.system.eventID` as in the dashboard).
- 100101 needs no `<field>` lines: its parent 61644 already matches only Sysmon event 16.
- `$(field)` puts the event's actual value into the description.
- **Levels:** 8 for a task deletion (often legitimate on its own); 12 for a Sysmon config change (should almost never happen without your knowledge).

### 9.5 Applying

```bash
sudo /var/ossec/bin/wazuh-analysisd -t && echo "RULES OK"     # check the syntax without starting anything
sudo systemctl restart wazuh-manager                           # rules are only loaded on (re)start
sudo systemctl status wazuh-manager --no-pager | grep Active   # active (running) since 12:43:42
sudo grep -iE "error|critical" /var/ossec/logs/ossec.log | tail -5   # nothing
```
![App Screenshot](images/Screenshot%202026-12-07%20124552.png)
> **Pitfall:** the first 4699 test (`LabTest2`) produced no alert because the manager **hadn't been restarted** after editing `local_rules.xml`. An `analysisd -t` that passes doesn't mean the rules are loaded.

### 9.6 Testing

On agent-windows, about one minute after the restart:
```powershell
schtasks /create /tn "LabTest3" /tr "C:\Windows\System32\notepad.exe" /sc once /st 23:59 /f
schtasks /delete /tn "LabTest3" /f
C:\Tools\Sysmon\Sysmon64.exe -c C:\Tools\Sysmon\sysmonconfig.xml
```
![App Screenshot](images/Screenshot%202026-12-07%20124540.png)
Search in `wazuh-alerts-*`: `rule.id: (100100 or 100101)`

| Time | Rule | Level | Description |
|---|---|---|---|
| 12:45:28.139 | **100100** | 8 | Scheduled task deleted: `\\LabTest3` by Administrator |
| 12:45:32.570 | **100101** | 12 | Sysmon configuration changed: `C:\\Tools\\Sysmon\\sysmonconfig.xml` |
![App Screenshot](images/Screenshot%202026-12-07%20124613.png)
✅ **Both gaps closed.** The doubled backslashes are cosmetic: the field values are stored with JSON escaping.

### 9.7 Known limitation of 100101

100101 catches Sysmon's config being **changed**, but not Sysmon being **stopped**: `Stop-Service Sysmon64` produces no event 16. Stopping it would leave Sysmon event 4 (*service state changed*) and System event 7036 (*service stopped*). Whether Wazuh alerts on either is **untested** (§13).

---

## 10. Search and query reference

### 10.1 Search syntax (DQL)

| Need | Correct | Wrong |
|---|---|---|
| Exclude a rule | `not rule.id: 60107`, or *Add filter → is not* | `rule.id ≠ 60107` (`≠` isn't valid; returns nothing) |
| Several values | `data.win.system.eventID: (4720 or 4732 or 4733 or 4726)` | — |
| Wildcard | `data.win.eventdata.commandLine: *labtest*` (the "Lucene syntax" warning can be ignored) | — |
| Event ID safely | `data.win.system.channel: "Security" and data.win.system.eventID: 4699` | the event ID alone (IDs repeat across logs) |
| Did an event arrive? (archive) | by source: `location: "/var/log/audit/audit.log"`, channel or event ID | `rule.groups: …` (unmatched events have no rule fields) |
| FIM for one file | `rule.groups: syscheck and syscheck.path: *labtest*` | — |
| Custom rules | `rule.id: (100100 or 100101)` | — |

### 10.2 Useful columns

| Use | Columns |
|---|---|
| Windows processes | `data.win.eventdata.commandLine`, `parentCommandLine`, `image`, `user` |
| Windows files / tasks | `data.win.eventdata.targetFilename`, `taskName`, `data.win.system.channel` |
| Linux commands | `data.audit.command`, `data.audit.exe` |
| File monitoring (both) | `syscheck.path`, `syscheck.event`, `syscheck.audit.user.name`, `syscheck.audit.process.name` |

### 10.3 Pinned filters

Threat Hunting pins `manager.name: server` (and `agent.id: …` when viewing a single agent). They hide anything recorded under another manager name or agent, so remove or disable them when results look incomplete.

### 10.4 Command-line tools

| Tool | Where | Use |
|---|---|---|
| `verify-agent-conf` | server | Check group `agent.conf` XML |
| `wazuh-analysisd -t` | server | Check all rules and decoders before a restart |
| `wazuh-logtest` | server | Test decoders and rules on text logs (**not** Windows events) |
| `manage_agents -r <id>` / `agent_control -l` | server | Remove / list agents |
| Dev Tools `_delete_by_query` | dashboard | Delete stored data by query |
| `auditctl -l` / `-s`, `ausearch -k` | Linux agent | Audit rules / receiver PID / recorded events |
| `auditpol /get` | Windows agent | Audit policy |
| Registry `SysmonDrv\Parameters`, `Get-FileHash` | Windows agent | Which Sysmon config is active |

---

## 11. Lessons learned

1. **Alerts aren't logs.** 4103 PowerShell events, 4699 task deletions and Sysmon config changes existed **only** in the archive until custom rules were written.
2. **The archive tells you which kind of gap you have**: a rule gap (event present, no alert) or a collection gap (event absent).
3. **One noisy audit setting can hide everything else.** 725 alerts in 15 minutes from 60107. Tune for volume before attack simulations.
4. **Paste multi-line commands carefully.** Merged lines (`Out-NullNew-Item`) failed silently; paste registry commands one line at a time.
5. **Check the base layer before suspecting the SIEM.** `ausearch` showing nothing proved the problem was in auditd, not Wazuh. The RAW-format theory went against that evidence and was wrong.
6. **Gather evidence before changing things.** One diagnostic block (journal, `auditctl -s`, log size, plugins, loginuid) found the real cause; guessing had made things worse (auditd ended up stopped).
7. **Two security agents can't share an exclusive resource.** On Linux, the kernel audit system allows one receiver and one rule set, and UpDive's Auditbeat deleted Wazuh's rules. **One SIEM per VM** is the reliable fix.
8. **Windows is different:** many readers of the same logs is fine. The risk there is shared settings (audit policy, Sysmon config, registry), which **were checked and are intact**.
9. **Treat unknown root processes as incidents until explained.** Snapshot, investigate read-only, rebuild the timeline (`dpkg.log`, journal, file times), find where data is going. Here it turned out to be legitimate software, installed four days earlier.
10. **Record every piece of software installed on test machines.** An agent missing from the lab notes cost hours of debugging.
11. **No result in the SIEM doesn't mean it didn't happen:** Sysmon's install (14:45) happened before collection started (15:08).
12. **Event IDs are only unique within a log:** System event 16 is not Sysmon event 16.
13. **`wazuh-logtest` can't reproduce Windows events.** Find parents by reading the ruleset, and test with real events.
14. **Attach custom rules to the deepest level-0 parent** (61644, not 60004).
15. **Rules load only on restart.** A passing `analysisd -t` isn't enough.
16. **whodata attribution can be wrong** while Wazuh is reloading its audit rules (80705/517 around the same time).
17. **Level 12 on an Administrators group change** (60154) is one of the most valuable alerts in the lab.

---

## 12. Lab state at the end of Part 2

### 12.1 Machines

| VM | Hostname | IP | Role | SIEM agents |
|---|---|---|---|---|
| Wazuh server | `server` | 192.168.211.10 | Wazuh 4.14.11 all-in-one (indexer, manager, dashboard), archive on | — |
| Original Linux VM | `agent` | 192.168.211.20 | **UpDive only** | UpDive 2.2.1 (Wazuh removed) |
| **wazuh-linux** | `wazuh` | 192.168.211.21 | Linux endpoint | **Wazuh 003** (+ auditd) |
| agent-windows | `AGENT-WINDOWS` | 192.168.211.30 | Windows endpoint | **Wazuh 002** + UpDive (no conflict) |

### 12.2 Wazuh agents and groups

| ID | Name | Groups | Config |
|---|---|---|---|
| 000 | server | — | manager |
| 002 | agent-windows | default, windows | 11 extra event logs, real-time/whodata file monitoring on 5 folders (§4.5) |
| 003 | wazuh-linux | linux | auditd `audit.log`, whodata file monitoring on 11 paths (§7.4) |

### 12.3 Endpoint configuration summary

| | agent-windows | wazuh-linux |
|---|---|---|
| OS auditing | Advanced audit policy, 4688 command line, PowerShell 4103/4104, Task Scheduler log, larger logs | auditd: `execve` for `auid>=1000` (`audit-wazuh-c`), `log_format = RAW` |
| Endpoint telemetry | Sysmon (SwiftOnSecurity, hash `055FEBC6…87162`) | — |
| Collection | 14 event logs | journal, dpkg, audit.log, netstat/last |
| File monitoring | Startup folders, hosts file (whodata); Public, Downloads (real time) | SSH, sudoers, cron, systemd, passwd/shadow/group (whodata) |

### 12.4 Custom rules (`local_rules.xml`)

| ID | Level | Parent | Detects | MITRE |
|---|---|---|---|---|
| 100100 | 8 | 60103 | Scheduled task deleted (4699) | T1053.005, T1070 |
| 100101 | 12 | 61644 | Sysmon configuration changed (Sysmon 16) | T1562.001 |



## 13. Open items

- [ ] **Sysmon-stopped test:** `Stop-Service Sysmon64` → check alerts and the archive for Sysmon event 4 and System event 7036 → `Start-Service Sysmon64`. If it's a gap, write rule **100102**.
- [ ] **Tune 92213** (level 15 when PowerShell starts): get the full `data.win.eventdata.targetFilename`, confirm the hypothesis, write a narrowly matching tuning rule.
- [ ] Tuning rule for the agent's own SCA false positives (92066 / 92201 when the parent process is the Wazuh agent), carried over from Part 1.
- [ ] Identify the scheduled task at **09:30:38** (`data.win.eventdata.taskName`).
- [ ] Confirm rule **60107** has stopped (search after 09:40).
- [ ] Confirm what rule **517** means, and whether whodata attribution gaps line up with 80705/517 alerts.
- [ ] Snapshot **`wazuh-enrolled`** on wazuh-linux.
- [ ] **Index retention** for `wazuh-archives-*` (e.g. 7–14 days) before the disk fills.
- [ ] Record the host PC's hardware (cores, threads, RAM). Four VMs plus a 16 GB Wazuh server may overload it (a soft lockup was seen in Part 1).

---

## 14. Next steps

1. **Close the open detection items:** the Sysmon-stopped test, 92213 tuning, SCA tuning.
2. **Phase 1: Atomic Red Team** on agent-windows (snapshot `pre-atomic` first). For each technique:
   - Does it produce an alert?
   - If not, is it in the archive (rule gap → write a rule) or missing entirely (collection gap → fix auditing or collection)?
   - Record the result in a coverage table.
3. **Phase 2: Kali Linux:**
   - Hydra brute force against wazuh-linux and the UpDive VM, to compare both SIEMs.
   - nmap scan, expected to be mostly invisible to host-based monitoring.
   - Wazuh **Active Response** to block the attacker automatically.
4. Run the same test actions against both SIEMs and record a side-by-side comparison.
