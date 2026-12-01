#!/usr/bin/env bash
# Deploys the custom rules on the Wazuh manager (run on the Wazuh VM).
#   sudo bash deploy-rules.sh /tmp/sysmon_lab_rules.xml
set -euo pipefail

SRC="${1:-sysmon_lab_rules.xml}"
DST="/var/ossec/etc/rules/sysmon_lab_rules.xml"

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
[ -f "$SRC" ] || { echo "Rule file not found: $SRC"; exit 1; }

echo "==> Checking the built-in Sysmon rule group"
if grep -rqs 'name="sysmon' /var/ossec/ruleset/rules/; then
  echo "    [OK] built-in 'sysmon' group found"
else
  echo "    [!] built-in 'sysmon' group not found - check /var/ossec/ruleset/rules"
fi

echo "==> Installing $DST"
[ -f "$DST" ] && cp "$DST" "$DST.bak.$(date +%s)"
install -o wazuh -g wazuh -m 660 "$SRC" "$DST"

echo "==> Testing the configuration and rules (wazuh-analysisd -t)"
if /var/ossec/bin/wazuh-analysisd -t; then
  echo "    [OK] rules load without errors"
else
  echo "    [X] rule test failed - fix the error above (backup kept as $DST.bak.*)"
  exit 1
fi

echo "==> Restarting wazuh-manager"
systemctl restart wazuh-manager
sleep 5
systemctl is-active wazuh-manager && echo "    [OK] wazuh-manager is running"
echo "Custom rules loaded: $(grep -c '<rule id=' "$DST")"
