# Endpoint Monitoring with Sysmon + Wazuh

**SIEM mini-project, Subject 5** · EPI Digital School · 5th year Cybersecurity Engineering · December 2026
**Author:** Saif Eddin Nairi

> Professor's brief: *Monitor a Windows machine using Sysmon and create detection rules.*

This project turns a Windows 11 machine into a monitored endpoint. **Sysmon** records detailed activity, the **Wazuh agent** ships it to a **Wazuh 4.14.8** manager, and **11 custom detection rules** mapped to **MITRE ATT&CK** raise alerts. The rules are managed as code: they are unit-tested on every push with GitHub Actions, and each one has a **Sigma** twin that converts to Splunk.

| What | Result |
|---|---|
| Custom Wazuh rules | 11 (IDs 100100-100110), including 1 correlation rule |
| ATT&CK techniques covered | 16 (15 by custom rules, plus brute force by default rules) |
| Safe attack simulations | 9 tests, all harmless and undone automatically |
| Unit tests | 19 sample events (14 positive, 5 negative), run in CI |
| Portability | 10 Sigma rules, converted to Splunk SPL in CI |
| Lab footprint | 1 VM only (6 GB RAM). The Windows host is the endpoint. |
| **Live test (1 Dec 2026)** | **11 / 11 custom rules fired.** 6 of the 9 attack tests raised no new default alert, only custom ones |

---

## 1. How this project fixes the usual weak points

| Weak point of a basic Sysmon + Wazuh lab | Fix in this project |
|---|---|
| Looks like coursework (default rules only) | 11 custom rules mapped to ATT&CK, a correlation rule (discovery burst), tuning notes, coverage measured before/after |
| Wazuh is less known by recruiters than Splunk/Sentinel | Every rule has a vendor-neutral **Sigma** twin in `sigma/`, converted to **Splunk SPL** in CI (`sigma/converted/splunk.spl`) |
| Attack tools (Atomic Red Team, Mimikatz) get blocked by Defender | `02-simulate-attacks.ps1` reproduces the *telemetry* of each technique with harmless actions, then cleans up. No Defender exclusion, no malware. |
| A Windows VM + Wazuh VM needs too much RAM | **No Windows VM.** The Windows 11 host is the endpoint, and only the Wazuh VM runs. The Sysmon config logs only what the rules need, so the host and the VM stay fast. |
| Rules can break silently | **Detection-as-code:** `tests/test_rules.py` checks structure, MITRE IDs and 19 sample events on every push (`.github/workflows/detection-ci.yml`) |
| Bypass by renaming binaries | Process rules match `OriginalFileName` from the PE header, so `powershell.exe` renamed to `update.exe` is still detected (see test case 2) |

---

## 2. Architecture

```mermaid
flowchart LR
  subgraph HOST["Windows 11 host = monitored endpoint"]
    SIM["02-simulate-attacks.ps1<br/>9 safe MITRE tests"] --> SYS["Sysmon<br/>lab config"]
    SYS -->|"Sysmon/Operational channel"| AG["Wazuh agent 4.14.8"]
    SEC["Security log<br/>4625, 4720, 4732, 4726"] --> AG
  end
  subgraph VM["VirtualBox VM: Wazuh 4.14.8 OVA"]
    MGR["wazuh-manager<br/>+ sysmon_lab_rules.xml"] --> IDX["wazuh-indexer"] --> DSB["wazuh-dashboard<br/>https://192.168.56.13"]
  end
  AG -->|"TCP 1514 / 1515<br/>host-only 192.168.56.0/24"| MGR
  GH["GitHub Actions<br/>detection-ci"] -.->|"tests every rule change"| MGR
```

### Resource plan (laptop: Intel i7-10750H, 6 cores / 12 threads, 24 GB DDR4, SSD)

| Component | Where | CPU | RAM | Why |
|---|---|---|---|---|
| Wazuh 4.14.8 OVA (manager + indexer + dashboard) | VirtualBox VM, host-only network | 2 vCPU | 6 GB | Indexer and dashboard need memory to stay responsive |
| Sysmon + Wazuh agent | Windows 11 host | < 1% | ~60 MB | The host is the endpoint, so no Windows VM is needed |
| Kali / Ubuntu VMs | Powered off | 0 | 0 | Not needed: attacks are simulated locally and safely |

The whole lab adds about 6 GB of RAM (the Wazuh VM), which fits in the 16 GB that were free on the laptop. Kali and Ubuntu stayed off.

---

## 3. Repository layout

```
.
├── README.md                         this report
├── sysmon/sysmonconfig-lab.xml       lightweight Sysmon configuration
├── wazuh/
│   ├── rules/sysmon_lab_rules.xml    11 custom detection rules (deploy on the manager)
│   └── agent/ossec-localfile-sysmon.xml   agent snippet that forwards the Sysmon channel
├── scripts/
│   ├── 01-setup-endpoint.ps1         installs Sysmon + Wazuh agent, audit policies
│   ├── 02-simulate-attacks.ps1       9 safe ATT&CK simulations (auto-cleanup)
│   ├── 03-cleanup.ps1                removes artefacts (-Uninstall removes the tools)
│   └── manager/
│       ├── deploy-rules.sh           installs and tests the rules on the Wazuh VM
│       └── collect-results.py        turns alerts.json into the results table
├── tests/
│   ├── test_rules.py                 detection-as-code unit tests
│   └── cases.json                    19 sample events with the expected rule
├── sigma/                            10 Sigma twins + converted Splunk queries
├── docs/
│   ├── attack-navigator-layer.json   coverage layer for the MITRE ATT&CK Navigator
│   └── screenshots/                  evidence
├── results/                          simulation log + results table
└── .github/workflows/detection-ci.yml
```

---

## 4. Setup (about 20 minutes)

### 4.1 Wazuh VM (VirtualBox)
1. Import `wazuh-4.14.8.ova`. In **Settings**: System, Base Memory **6144 MB**, Processors **2**. Network, Adapter 1: **Host-only Adapter** (192.168.56.0/24).
2. Start the VM, log in (`wazuh-user` / `wazuh`), and check its IP with `ip a` (this lab uses `192.168.56.13`).
3. Open `https://192.168.56.13` from Windows and log in to the dashboard.

### 4.2 Windows endpoint (PowerShell as Administrator, in the repository folder)
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
Get-ChildItem -Recurse | Unblock-File
.\scripts\01-setup-endpoint.ps1 -ManagerIP 192.168.56.13
```
The script checks that TCP 1514/1515 are reachable, installs **Sysmon** with `sysmon/sysmonconfig-lab.xml`, installs the **Wazuh agent 4.14.8** (same version as the manager) as `WIN-ENDPOINT-01`, adds the Sysmon channel to `ossec.conf`, enables the *Logon*, *User Account Management* and *Security Group Management* audit policies (by GUID, so it works on English or French Windows), and restarts the agent.

### 4.3 Custom rules on the Wazuh manager
From Windows (the OpenSSH client is built in):
```powershell
scp .\wazuh\rules\sysmon_lab_rules.xml .\scripts\manager\deploy-rules.sh .\scripts\manager\collect-results.py wazuh-user@192.168.56.13:/tmp/
ssh wazuh-user@192.168.56.13
```
On the VM:
```bash
cd /tmp && sudo bash deploy-rules.sh /tmp/sysmon_lab_rules.xml
```
`deploy-rules.sh` backs up any older version, installs the file in `/var/ossec/etc/rules/`, validates it with `wazuh-analysisd -t`, and only then restarts `wazuh-manager`.

*Alternative without SSH:* Dashboard, then **Server management > Rules > Custom rules > Add new rules file**. Name it `sysmon_lab_rules.xml`, paste the file, save, and restart the manager when asked.

---

## 5. Sysmon configuration (`sysmon/sysmonconfig-lab.xml`)

Principle: **log what the rules need, drop the noise.** Every event type is explicitly ON, filtered, or OFF.

| Sysmon event | Setting | Reason |
|---|---|---|
| 1 Process creation | ON, except noisy trusted apps (browsers, Defender, VirtualBox, Wazuh agent, conhost) | Core telemetry for 8 of the 11 rules |
| 3 Network connection | Only PowerShell, cmd, certutil, mshta, rundll32, regsvr32, bitsadmin, wscript, cscript | Catches downloads by script hosts without logging all browser traffic |
| 11 File create | Startup folder and `C:\Windows\System32\Tasks\` only | Persistence locations |
| 12/13/14 Registry | Run/RunOnce, Policies\Explorer\Run, Winlogon Shell/Userinit | Autostart persistence |
| 6, 8, 19-21, 25 | ON (rare, high value) | Driver loads, injection, WMI persistence, process tampering |
| 4, 16 | Always logged by Sysmon | Service state and configuration changes (rule 100109) |
| 2, 5, 7, 9, 10, 15, 17, 18, 22, 23, 24 | OFF | High volume, not used by this rule set |

Hashes: SHA256 and IMPHASH, for hunting and threat intelligence lookups.

---

## 6. Detection rules (`wazuh/rules/sysmon_lab_rules.xml`)

| ID | Level | Detection | Log source | MITRE ATT&CK | Logic (short) |
|---|---|---|---|---|---|
| 100100 | 10 | PowerShell encoded command | Sysmon 1 | T1059.001, T1027 | OriginalFileName PowerShell/pwsh, and `-e*` followed by a Base64 blob |
| 100101 | 12 | PowerShell download cradle | Sysmon 1 | T1059.001, T1105 | `Net.WebClient`, `DownloadString`, `Invoke-WebRequest`, `iwr`, BITS... |
| 100102 | 10 | Scheduled task created | Sysmon 1 | T1053.005 | schtasks.exe with `/create` |
| 100103 | 12 | Registry Run key persistence | Sysmon 13 | T1547.001 | TargetObject under `CurrentVersion\Run` or `RunOnce` |
| 100104 | 3 | Discovery command (building block) | Sysmon 1 | T1082, T1087.001, T1016, T1033 | whoami, net, systeminfo, ipconfig, tasklist, netstat, arp, route... |
| **100105** | 12 | **Discovery burst (correlation)** | rule 100104 | T1082, T1087.001 | **5 discovery commands in 120 s on the same host** |
| 100106 | 12 | Local account created | Sysmon 1 | T1136.001 | net/net1 `user ... /add` |
| 100107 | 13 | Added to local Administrators | Sysmon 1 | T1098, T1078.003 | net/net1 `localgroup administrat* ... /add` (EN + FR names) |
| 100108 | 10 | Certutil as a LOLBin | Sysmon 1 | T1140, T1027, T1105 | certutil `-encode`, `-decode`, `-urlcache`... |
| 100109 | 10 | Sysmon configuration changed | Sysmon 16 | T1562.001 | Any configuration change (possible blinding of monitoring) |
| 100110 | 8 | PowerShell outbound connection | Sysmon 3 | T1071.001, T1105 | PowerShell to a non-loopback IP |

**Default Wazuh rules also used** (no custom rule needed): failed logons and brute force (Security 4625, single and multiple failures), user created (4720), member added to a security group (4732), user deleted (4726).

Design choices:
- **Robust parent:** each rule is a child of the built-in `sysmon` group and checks the Sysmon event ID itself, so it does not depend on version-specific sub-group names.
- **Anti-evasion:** `OriginalFileName` instead of the image path, and `.` instead of `\` in path patterns, because Wazuh stores Windows backslashes escaped.
- **Noise control:** 100104 is level 3 (not shown as a real alert). Only the correlation 100105 is a real alert, because one `whoami` is normal but ten recon commands in two minutes are not.

---

## 7. Safe attack simulation (`scripts/02-simulate-attacks.ps1`)

| Test | Technique | Harmless action | Expected alert |
|---|---|---|---|
| T01 | T1059.001, T1027 | Runs `Write-Output` through `-EncodedCommand` | 100100 |
| T02 | T1059.001, T1105 | `Net.WebClient.DownloadString('https://example.com')`, nothing executed | 100101, 100110 |
| T03 | T1053.005 | Creates the task `SIEMLab-Persistence-Test`, then deletes it | 100102 |
| T04 | T1547.001 | Adds the HKCU Run value `SIEMLabTest` (notepad), then removes it | 100103 |
| T05 | T1082, T1087.001, T1016, T1033 | 10 read-only discovery commands | 100104 x N, then 100105 |
| T06 | T1136.001, T1098 | Creates `siemlab_tmp`, adds it to Administrators, deletes it 2 s later | 100106, 100107, plus default 4720/4732/4726 |
| T07 | T1110.001 | 15 failed logons with a non-existent account (nothing can be locked) | Default 4625 rules (single and multiple failures) |
| T08 | T1140, T1027 | certutil encodes and decodes a text file, then deletes it | 100108 |
| T09 | T1562.001 | Re-applies the same Sysmon config | 100109 |

Every test is logged with a UTC timestamp in `results/simulation-log.csv`. `03-cleanup.ps1` removes anything left over.

---

## 8. Results (live test, 1 December 2026)

The simulation ran from 22:45:46 to 22:46:50 UTC on `WIN-ENDPOINT-01`. The full alert table is in [results/results.md](results/results.md) and the test log is in [results/simulation-log.csv](results/simulation-log.csv).

**11 / 11 custom rules fired: full coverage.**

| Test | Technique | Custom rules that fired (UTC) | Default rules first seen during the test |
|---|---|---|---|
| T01 | T1059.001, T1027 | 100100 (22:45:47) | none |
| T02 | T1059.001, T1105, T1071.001 | 100101 (22:45:51), 100110 to 104.20.23.154:443 (22:45:53) | none |
| T03 | T1053.005 | 100102 (22:45:55) | none |
| T04 | T1547.001 | 100103 (22:46:00) | none |
| T05 | T1082, T1087.001, T1016, T1033 | 100104 x16, then the burst 100105 (22:46:05) | none (the default rule 92031 only flags single discovery commands at level 3) |
| T06 | T1136.001, T1098 | 100106 x2, 100107 x2 (22:46:13) | 60109 user created, 60110 user changed, 60154 Administrators group changed, 60160, 60170, 60111 user deleted |
| T07 | T1110.001 | none (by design) | 60122 logon failure x14, 60204 multiple logon failures (22:46:18-20) |
| T08 | T1140, T1027 | 100108 x2 (22:46:45) | none |
| T09 | T1562.001 | 100109 (22:46:48) | none |

### What the results show

- **The custom rules close real gaps.** Six tests (T01, T02, T03, T04, T08, T09) raised no new default rule during the test window. Encoded PowerShell, download cradles, scheduled tasks, Run keys, certutil and Sysmon tampering were detected only by this project's rules.
- **Correlation turns noise into one alert.** The default ruleset flags single discovery commands at level 3. Rule 100105 turned 16 discovery events into one level-12 alert.
- **Two layers agree on account abuse.** For T06, the default rules saw the Security events (4720, 4732, 4726) and the custom rules saw the command line that caused them, including the password typed in clear text.
- **Brute force stays with the default rules.** 60122 and 60204 caught T07 as expected, so no custom rule was needed.

### Alert volume (590 alerts in 60 minutes)

| Source | Alerts | Share |
|---|---|---|
| Compliance scan (SCA, CIS Windows 11 benchmark: rules 19005-19009) | 483 | 81.9% |
| Agent install and first scans (501, 503, 506, 92021, 92066, 92031, 92052, 92036) | 51 | 8.6% |
| Custom rules during the attack | 29 | 4.9% |
| Default rules during the attack (T06, T07) | 27 | 4.6% |

Only about 1 alert in 10 was attack-related. In a real SOC, the compliance (SCA) results would go to a compliance dashboard, not to the analysts' alert queue. That is the next tuning step.

**Bonus compliance finding:** Wazuh SCA scored this laptop **26%** on the *CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0* (rule 19005). It is a personal laptop that is not joined to a domain, so a low score is expected. The failed checks (password history, maximum password age, unneeded services) give a ready-made hardening list.

### Evidence

| | |
|---|---|
| Agent active | ![Agent active](docs/screenshots/02-agent-active.png) |
| Sysmon events received | ![Sysmon events](docs/screenshots/03-sysmon-events.png) |
| Custom alerts (`rule.groups: lab_detections`) | ![Custom alerts](docs/screenshots/04-custom-alerts.png) |
| MITRE ATT&CK view | ![MITRE](docs/screenshots/05-mitre-view.png) |
| CI passing | ![CI](docs/screenshots/07-ci-green.png) |

To regenerate the results table on the Wazuh VM:
```bash
sudo python3 /tmp/collect-results.py --agent WIN-ENDPOINT-01 --minutes 60 --output /tmp/results.md
```

---

## 9. Detection-as-code

- **Rules in Git.** Every change to `wazuh/rules/` is reviewed and versioned.
- **Unit tests.** `python tests/test_rules.py` checks that the XML is valid, IDs are unique and in the custom range, levels are 0-15, every rule has a description and MITRE IDs, correlations point to real rules, and **19 sample events** trigger exactly the expected rule, or nothing for the 5 negative cases. When several rules match, the highest level wins, as in Wazuh.
- **CI.** `.github/workflows/detection-ci.yml` runs the tests and converts the Sigma rules on every push.
- **Safe deployment.** `deploy-rules.sh` validates with `wazuh-analysisd -t` *before* restarting the manager, and keeps a backup.
- **Portability.** `sigma/` holds a vendor-neutral twin of each rule. `sigma convert -t splunk -p sysmon sigma/` produces `sigma/converted/splunk.spl`.
- **Coverage map.** Load `docs/attack-navigator-layer.json` in the [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (Open Existing Layer, Upload from local).

---

## 10. False positives and tuning

| Rule | Possible false positive | Tuning |
|---|---|---|
| 100100 | Management agents (SCCM, RMM) using encoded commands | Add a level-0 child rule for the known parent process |
| 100101 / 100110 | Admin scripts downloading installers | Allow-list known domains or signed parent processes |
| 100102 | Installers creating update tasks | Exclude known task names |
| 100103 | Software adding itself to startup | Exclude signed vendor paths |
| 100104 | **Seen in the live test:** `net use \\127.0.0.1\IPC$` (test T07, a logon attempt) matched the discovery building block, because the rule accepts any `net.exe` command | Exclude ` use ` from 100104. Impact here was low: 100104 is level 3 and only feeds the burst rule |
| 100105 | An admin troubleshooting a machine | Raise the threshold or exclude admin workstations |
| 100106 / 100107 | IT onboarding | Correlate with the ticketing system or the onboarding account |
| 100109 | Planned Sysmon updates | Expected during change windows only |

---

## 11. Limitations and next steps

- The endpoint is the lab host itself. In production, endpoints would be separate machines managed by GPO or Intune.
- The simulations reproduce telemetry, not real malware. Credential dumping (LSASS) was **not** run on purpose, so the host is never put at risk. A disposable Windows VM with Atomic Red Team is the next step.
- Command-line rules can be bypassed by attackers who avoid the command line (for example direct API calls). Event-based rules (Security 4720/4732, Sysmon 13) add a second layer.
- Next steps: Sysmon events 10 (LSASS access) and 22 (DNS) with tuned filters; Wazuh active response to isolate the host; automatic IOC enrichment (VirusTotal / AbuseIPDB) in Python; a CI job that replays the sample events in a real `wazuh-manager` container with `wazuh-logtest`.

---

## 12. Quick reproduce

```powershell
# Windows, PowerShell as Administrator
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\01-setup-endpoint.ps1 -ManagerIP 192.168.56.13
scp .\wazuh\rules\sysmon_lab_rules.xml .\scripts\manager\* wazuh-user@192.168.56.13:/tmp/
ssh -t wazuh-user@192.168.56.13 "cd /tmp && sudo bash deploy-rules.sh /tmp/sysmon_lab_rules.xml"
.\scripts\02-simulate-attacks.ps1
ssh -t wazuh-user@192.168.56.13 "sudo python3 /tmp/collect-results.py --agent WIN-ENDPOINT-01 --output /tmp/results.md"
scp wazuh-user@192.168.56.13:/tmp/results.md .\results\
.\scripts\03-cleanup.ps1            # add -Uninstall to remove Sysmon and the agent
python tests\test_rules.py          # detection-as-code tests
```

---

## 13. References

- Microsoft Sysinternals, Sysmon: https://learn.microsoft.com/sysinternals/downloads/sysmon
- Wazuh documentation, rules syntax and Windows agent: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- MITRE ATT&CK Enterprise: https://attack.mitre.org/
- Sigma rule specification and pySigma: https://sigmahq.io/
- Course material: EPI Digital School SIEM module, TP0-TP4 (Wazuh 4.14)
