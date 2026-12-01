#!/usr/bin/env python3
"""Detection-as-code unit tests for wazuh/rules/sysmon_lab_rules.xml.

What it checks (no Wazuh needed, runs in CI in about one second):
  1. The rule file and the Sysmon config are well-formed XML.
  2. Rule IDs are unique, in the custom range, levels are 0-15, every rule has a
     description and at least one MITRE ATT&CK ID.
  3. Every correlation rule points to an existing rule.
  4. Each sample event in tests/cases.json triggers exactly the expected rule
     (positive cases) or no rule at all (negative cases). Like Wazuh, when several
     rules match, the one with the highest level wins.
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "wazuh" / "rules" / "sysmon_lab_rules.xml"
SYSMON = ROOT / "sysmon" / "sysmonconfig-lab.xml"
CASES = ROOT / "tests" / "cases.json"
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"

failures = []


def check(cond, msg):
    if not cond:
        failures.append(msg)


def load_rules():
    root = ET.parse(RULES).getroot()
    rules = []
    for r in root.iter("rule"):
        fields = []
        for f in r.findall("field"):
            flags = 0
            pattern = f.text or ""
            fields.append({
                "name": f.get("name"),
                "regex": re.compile(pattern, flags),
                "negate": f.get("negate", "no") == "yes",
            })
        rules.append({
            "id": r.get("id"),
            "level": int(r.get("level")),
            "if_group": (r.findtext("if_group") or "").strip(),
            "if_matched_sid": (r.findtext("if_matched_sid") or "").strip(),
            "frequency": r.get("frequency"),
            "description": (r.findtext("description") or "").strip(),
            "mitre": [m.text for m in r.findall("mitre/id")],
            "fields": fields,
        })
    return rules


def get_field(event, dotted):
    node = event
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node if isinstance(node, str) else None


def rule_matches(rule, event):
    if rule["if_matched_sid"]:
        return False  # correlation rules are checked structurally, not per event
    if rule["if_group"] == "sysmon":
        if get_field(event, "win.system.channel") != SYSMON_CHANNEL:
            return False
    for f in rule["fields"]:
        value = get_field(event, f["name"])
        if value is None:
            return False
        hit = f["regex"].search(value) is not None
        if hit == f["negate"]:
            return False
    return True


def main():
    # 1. XML well-formed
    for path in (RULES, SYSMON):
        try:
            ET.parse(path)
        except ET.ParseError as exc:
            failures.append(f"{path.name}: invalid XML ({exc})")
    if failures:
        report()

    rules = load_rules()
    ids = [r["id"] for r in rules]

    # 2. Structure
    check(len(ids) == len(set(ids)), f"duplicate rule IDs: {ids}")
    for r in rules:
        check(100000 <= int(r["id"]) <= 120000, f"{r['id']}: outside custom range 100000-120000")
        check(0 <= r["level"] <= 15, f"{r['id']}: level {r['level']} not in 0-15")
        check(r["description"] != "", f"{r['id']}: missing description")
        check(len(r["mitre"]) > 0, f"{r['id']}: missing MITRE ATT&CK ID")
        for t in r["mitre"]:
            check(re.fullmatch(r"T\d{4}(\.\d{3})?", t) is not None, f"{r['id']}: bad MITRE ID {t}")
        # 3. Correlation integrity
        if r["if_matched_sid"]:
            check(r["if_matched_sid"] in ids, f"{r['id']}: if_matched_sid {r['if_matched_sid']} does not exist")
            check(r["frequency"] is not None and int(r["frequency"]) >= 2, f"{r['id']}: correlation needs frequency >= 2")

    # 4. Behaviour on sample events
    cases = json.loads(CASES.read_text(encoding="utf-8"))
    tested = set()
    for case in cases:
        hits = [r for r in rules if rule_matches(r, case["event"])]
        winner = max(hits, key=lambda r: r["level"])["id"] if hits else None
        status = "PASS" if winner == case["expected"] else "FAIL"
        print(f"  {status}  {case['name']:<62} expected={case['expected']}  got={winner}")
        if status == "FAIL":
            failures.append(f"case '{case['name']}': expected {case['expected']}, got {winner}")
        if case["expected"]:
            tested.add(case["expected"])

    untested = [r["id"] for r in rules if not r["if_matched_sid"] and r["id"] not in tested]
    check(not untested, f"rules without a positive test case: {untested}")
    print(f"\n{len(rules)} rules, {len(cases)} test cases")
    report()


def report():
    if failures:
        print("\nFAILED:")
        for f in failures:
            print("  - " + f)
        sys.exit(1)
    print("ALL CHECKS PASSED")
    sys.exit(0)


if __name__ == "__main__":
    main()
