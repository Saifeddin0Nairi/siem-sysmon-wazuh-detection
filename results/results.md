## Results: alerts from `WIN-ENDPOINT-01` (last 60 min, level >= 3)

- Custom rules that fired: **11 / 11**
- Default Wazuh rules that fired: **22**
- Total alerts: **590**

| First seen (UTC) | Rule | Type | Level | Alerts | MITRE | Description |
|---|---|---|---|---|---|---|
| 22:40:47 | 501 | default | 3 | 1 |  | New wazuh agent connected. |
| 22:40:47 | 92021 | default | 3 | 16 | T1070.004 | Powershell was used to delete files or directories |
| 22:40:47 | 92066 | default | 4 | 16 | T1059.001 | C:\\Windows\\SysWOW64\\SecEdit.exe binary in a suspicious location launched by C:\\Windows\\... |
| 22:40:47 | 92031 | default | 3 | 10 | T1087 | Discovery activity executed |
| 22:40:51 | 19007 | default | 7 | 348 |  | CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0: Ensure 'Enforce password history' is s... |
| 22:40:51 | 19008 | default | 3 | 125 |  | CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0: Ensure 'Maximum password age' is set t... |
| 22:40:51 | 19009 | default | 3 | 9 |  | CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0: Ensure 'Computer Browser (Browser)' is... |
| 22:41:03 | 19005 | default | 9 | 1 |  | SCA summary: CIS Microsoft Windows 11 Enterprise Benchmark v3.0.0: Score less than 30% (26) |
| 22:41:08 | 506 | default | 3 | 1 | T1562.001 | Wazuh agent stopped. |
| 22:41:09 | 503 | default | 3 | 1 |  | Wazuh agent started. |
| 22:41:09 | 92052 | default | 4 | 4 | T1059.003 | Windows command prompt started by an abnormal process |
| 22:41:09 | 92036 | default | 3 | 2 | T1059.003, T1574.001 | A C:\\Windows\\SysWOW64\\net.exe binary was started by a Windows cmd shell |
| 22:45:47 | 100100 | custom | 10 | 1 | T1059.001, T1027 | PowerShell started with an encoded command (obfuscation): \"C:\\WINDOWS\\System32\\WindowsPo... |
| 22:45:51 | 100101 | custom | 12 | 1 | T1059.001, T1105 | PowerShell download cradle on the command line (possible payload download): \"C:\\WINDOWS\\S... |
| 22:45:53 | 100110 | custom | 8 | 1 | T1071.001, T1105 | PowerShell outbound connection to 104.20.23.154:443  |
| 22:45:55 | 100102 | custom | 10 | 1 | T1053.005 | Scheduled task created from the command line (persistence): \"C:\\WINDOWS\\system32\\schtask... |
| 22:46:00 | 100103 | custom | 12 | 1 | T1547.001 | Registry Run key modified (persistence): HKU\\S-1-5-21-1876607815-867269299-2674379300-1001\... |
| 22:46:05 | 100104 | custom | 3 | 16 | T1082, T1087.001, T1016, T1033 | Discovery command executed: \"C:\\WINDOWS\\system32\\whoami.exe\" /all |
| 22:46:05 | 100105 | custom | 12 | 1 | T1082, T1087.001 | Discovery burst: 5 or more reconnaissance commands in 2 minutes on the same host (hands-on-k... |
| 22:46:13 | 60160 | default | 5 | 2 | T1484 | Domain Users Group Changed |
| 22:46:13 | 60109 | default | 8 | 2 | T1098 | User account enabled or created |
| 22:46:13 | 100106 | custom | 12 | 2 | T1136.001 | Local user account created from the command line: \"C:\\WINDOWS\\system32\\net.exe\" user si... |
| 22:46:13 | 60110 | default | 8 | 1 | T1098 | User account changed |
| 22:46:13 | 100107 | custom | 13 | 2 | T1098, T1078.003 | Account added to the local Administrators group (privilege escalation): \"C:\\WINDOWS\\syste... |
| 22:46:13 | 60170 | default | 5 | 2 | T1484 | Users Group Changed |
| 22:46:13 | 60154 | default | 12 | 2 | T1484 | Administrators Group Changed |
| 22:46:15 | 92033 | default | 3 | 1 | T1087, T1059.001 | Discovery activity spawned via powershell execution |
| 22:46:15 | 92039 | default | 3 | 1 | T1087 | A net.exe account discovery command was initiated |
| 22:46:15 | 60111 | default | 8 | 1 | T1098, T1531 | User account disabled or deleted |
| 22:46:18 | 60122 | default | 5 | 14 | T1531 | Logon Failure - Unknown user or bad password |
| 22:46:20 | 60204 | default | 10 | 1 | T1110 | Multiple Windows Logon Failures |
| 22:46:45 | 100108 | custom | 10 | 2 | T1140, T1027, T1105 | Certutil used to encode, decode or download data (living off the land): \"C:\\WINDOWS\\syste... |
| 22:46:48 | 100109 | custom | 10 | 1 | T1562.001 | Sysmon configuration changed (possible defense tampering): D:\\5eme cyberSecurity\\SIEM\\sie... |

**Custom rules that did not fire:** none - full coverage
