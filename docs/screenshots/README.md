# Screenshots (evidence)

Save your screenshots here with these exact names so the main README shows them:

| File | What to capture |
|---|---|
| `01-virtualbox.png` | VirtualBox with only the Wazuh VM running (6 GB RAM, 4 CPUs) |
| `02-agent-active.png` | Wazuh dashboard, Agents: `WIN-ENDPOINT-01` is **Active** |
| `03-sysmon-events.png` | Threat Hunting / Discover: Sysmon events from the endpoint (`data.win.system.channel: Microsoft-Windows-Sysmon/Operational`) |
| `04-custom-alerts.png` | Threat Hunting > Events filtered with `rule.groups: lab_detections` |
| `05-mitre-view.png` | Wazuh MITRE ATT&CK module for the endpoint |
| `06-attack-navigator.png` | `docs/attack-navigator-layer.json` opened in the ATT&CK Navigator |
| `07-ci-green.png` | GitHub Actions: `detection-ci` passed |
