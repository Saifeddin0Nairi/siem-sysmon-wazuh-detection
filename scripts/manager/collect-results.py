#!/usr/bin/env python3
"""Summarise the alerts the Windows endpoint raised during the simulation.

Run on the Wazuh VM after 02-simulate-attacks.ps1:
    sudo python3 collect-results.py --agent WIN-ENDPOINT-01 --minutes 60 --output /tmp/results.md

It reads /var/ossec/logs/alerts/alerts.json and prints a Markdown report:
which custom rules fired, which default Wazuh rules fired, and which custom
rules did not fire (the coverage gap).
"""
import argparse
import datetime as dt
import json
from collections import OrderedDict

CUSTOM = OrderedDict([
    ("100100", "PowerShell encoded command"),
    ("100101", "PowerShell download cradle"),
    ("100102", "Scheduled task created"),
    ("100103", "Registry Run key persistence"),
    ("100104", "Discovery command (building block)"),
    ("100105", "Discovery burst (correlation)"),
    ("100106", "Local account created"),
    ("100107", "Account added to Administrators"),
    ("100108", "Certutil encode/decode"),
    ("100109", "Sysmon configuration changed"),
    ("100110", "PowerShell outbound connection"),
])


def cell(text, limit=95):
    text = str(text).replace("|", "/").replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", default="WIN-ENDPOINT-01")
    ap.add_argument("--minutes", type=int, default=60)
    ap.add_argument("--min-level", type=int, default=3)
    ap.add_argument("--file", default="/var/ossec/logs/alerts/alerts.json")
    ap.add_argument("--output", help="also write the report to this file")
    args = ap.parse_args()
    lines = []
    out = lines.append

    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=args.minutes)
    seen = OrderedDict()
    with open(args.file, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                alert = json.loads(line)
            except ValueError:
                continue
            if alert.get("agent", {}).get("name") != args.agent:
                continue
            rule = alert.get("rule", {})
            if int(rule.get("level", 0)) < args.min_level:
                continue
            try:
                ts = dt.datetime.strptime(alert["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
            except (KeyError, ValueError):
                continue
            if ts < since:
                continue
            rid = str(rule.get("id"))
            row = seen.setdefault(rid, {
                "level": rule.get("level"),
                "desc": rule.get("description", ""),
                "mitre": ", ".join(rule.get("mitre", {}).get("id", [])),
                "count": 0,
                "first": ts,
            })
            row["count"] += 1

    fired_custom = [r for r in CUSTOM if r in seen]
    out(f"## Results: alerts from `{args.agent}` (last {args.minutes} min, level >= {args.min_level})\n")
    out(f"- Custom rules that fired: **{len(fired_custom)} / {len(CUSTOM)}**")
    out(f"- Default Wazuh rules that fired: **{len([r for r in seen if r not in CUSTOM])}**")
    out(f"- Total alerts: **{sum(r['count'] for r in seen.values())}**\n")
    out("| First seen (UTC) | Rule | Type | Level | Alerts | MITRE | Description |")
    out("|---|---|---|---|---|---|---|")
    for rid, r in sorted(seen.items(), key=lambda kv: kv[1]["first"]):
        kind = "custom" if rid in CUSTOM else "default"
        out(f"| {r['first'].strftime('%H:%M:%S')} | {rid} | {kind} | {r['level']} | {r['count']} | "
              f"{cell(r['mitre'], 40)} | {cell(r['desc'])} |")
    missing = [f"{r} ({CUSTOM[r]})" for r in CUSTOM if r not in seen]
    out("\n**Custom rules that did not fire:** " + (", ".join(missing) if missing else "none - full coverage"))
    report = "\n".join(lines) + "\n"
    print(report, end="")
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)


if __name__ == "__main__":
    main()
