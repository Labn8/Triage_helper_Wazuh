#!/usr/bin/env python3
"""Wazuh triage helper. Read-only: reads alerts, writes draft case notes."""
import os, re, sys, json, time, ipaddress, pathlib
import requests, urllib3
import getpass

urllib3.disable_warnings()  # lab only: Wazuh uses a self-signed certificate
INDEXER = os.environ.get("WAZUH_INDEXER", "https://127.0.0.1:9200")
AUTH = (os.environ.get("WAZUH_USER") or input("Wazuh username: "),
        os.environ.get("WAZUH_PASS") or getpass.getpass("Wazuh password: "))
VT_KEY = os.environ.get("VT_API_KEY")
ABUSE_KEY = os.environ.get("ABUSEIPDB_KEY")
MIN_LEVEL = int(os.environ.get("MIN_LEVEL", "7"))
CASE_DIR = pathlib.Path.home() / "soc-cases"
STATE = CASE_DIR / ".last_timestamp"
CASE_DIR.mkdir(exist_ok=True)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
CHECKLISTS = {
    "Suspected brute force": [
        "Identify target account and system",
        "Find failed logons by source and count",
        "Check for a later success from the same source",
        "Lock or disable the account if compromised",
        "Block the source and force a password reset",
        "Enable or confirm MFA",
        "Escalate with a timeline"],
    "Malware or endpoint alert": [
        "Confirm the alert and affected host",
        "Isolate the host from the network",
        "Collect process, hash and parent details",
        "Check hashes and domains against threat intelligence",
        "Search for the same indicators on other hosts",
        "Remove persistence and clean or reimage",
        "Document and close with lessons learned"],
    "General alert review": [
        "Confirm the alert is real and not a test you ran",
        "Identify the affected host and user",
        "Check what happened before and after in the logs",
        "Decide: escalate, contain or close",
        "Record the decision and reasoning"],
}
def fetch_alerts(cursor):
    filters = [{"range": {"rule.level": {"gte": MIN_LEVEL}}}]
    body = {"size": 100,
            "sort": [{"@timestamp": "asc"}, {"id": "asc"}],
            "query": {"bool": {"filter": filters}}}
    if cursor:
        body["search_after"] = cursor
    else:
        filters.append({"range": {"@timestamp": {"gt": "now-1h"}}})
    r = requests.post(f"{INDEXER}/wazuh-alerts-*/_search", json=body,
                      auth=AUTH, verify=False, timeout=60)
    r.raise_for_status()
    return r.json()["hits"]["hits"]

def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False
    
def vt_lookup(kind, value):
    if not VT_KEY:
        return "VirusTotal key not set"
    time.sleep(16)  # free tier allows about 4 requests a minute
    r = requests.get(f"https://www.virustotal.com/api/v3/{kind}/{value}",
                     headers={"x-apikey": VT_KEY}, timeout=30)
    if r.status_code == 404:
        return "not found on VirusTotal"
    if r.status_code != 200:
        return f"lookup failed ({r.status_code})"
    s = r.json()["data"]["attributes"]["last_analysis_stats"]
    return f"{s.get('malicious', 0)} malicious, {s.get('suspicious', 0)} suspicious"

def abuse_lookup(ip):
    if not ABUSE_KEY:
        return "AbuseIPDB key not set"
    r = requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                     headers={"Key": ABUSE_KEY, "Accept": "application/json"}, timeout=30)
    if r.status_code != 200:
        return f"lookup failed ({r.status_code})"
    return f"abuse confidence {r.json()['data']['abuseConfidenceScore']}%"


def pick_checklist(desc):
    d = desc.lower()
    if any(k in d for k in ("brute", "authentication fail", "logon fail", "multiple failed")):
        return "Suspected brute force"
    if any(k in d for k in ("powershell", "malware", "sysmon", "persistence", "scheduled task")):
        return "Malware or endpoint alert"
    return "General alert review"


def build_note(a):
    rule = a.get("rule", {})
    agent = a.get("agent", {})
    dump = json.dumps(a)
    ips = sorted(set(IP_RE.findall(dump)))
    hashes = sorted(set(SHA256_RE.findall(dump)))
    mitre = rule.get("mitre", {})
    desc = rule.get("description", "unknown")
    checklist = pick_checklist(desc)
    lines = [
        f"# Draft case note: {desc}", "",
        "> DRAFT written by the triage helper. Verify against the raw alert before acting.", "",
        "## Summary",
        f"- Time: {a.get('@timestamp')}",
        f"- Rule: {rule.get('id')} (level {rule.get('level')})",
        f"- Host: {agent.get('name')} ({agent.get('ip')})",
        f"- ATT&CK: {', '.join(mitre.get('id', [])) or 'none mapped'}"
        f" {', '.join(mitre.get('technique', []))}", "",
        "## Indicators"]
    if not ips and not hashes:
        lines.append("- None found")
    for ip in ips:
        if is_public(ip):
            lines.append(f"- IP {ip}: VirusTotal {vt_lookup('ip_addresses', ip)}; "
                         f"AbuseIPDB {abuse_lookup(ip)}")
        else:
            lines.append(f"- IP {ip}: private or lab address, no public reputation data")
    for h in hashes:
        lines.append(f"- SHA256 {h}: VirusTotal {vt_lookup('files', h)}")
    lines += ["", f"## Suggested checklist: {checklist}"]
    lines += [f"- [ ] {step}" for step in CHECKLISTS[checklist]]
    lines += ["", "## What to check next",
              "- Look at events from the same host just before and after this alert",
              "- Check whether the source also appears in other alerts",
              "- Confirm whether this matches a scheduled lab test", "",
              "## Analyst decision (you fill this in)",
              "- Decision: escalate / contain / close", "- Reasoning:", "",
              "## Raw alert (excerpt)", "```", (a.get("full_log") or dump)[:1500], "```"]
    return "\n".join(lines)


def write_note(a):
    stamp = re.sub(r"[^0-9A-Za-z]+", "-", str(a.get("@timestamp", "x")))[:19]
    name = f"{stamp}_rule{a.get('rule', {}).get('id', 'x')}_{a.get('agent', {}).get('name', 'x')}_{a.get('id', 'x')}.md"
    path = CASE_DIR / name
    path.write_text(build_note(a), encoding="utf-8")
    return path

def main(loop):
    cursor = json.loads(STATE.read_text()) if STATE.exists() else None
    while True:
        hits = []
        try:
            hits = fetch_alerts(cursor)
            for h in hits:
                print("wrote", write_note(h["_source"]))
                cursor = h["sort"]
                STATE.write_text(json.dumps(cursor))
        except requests.RequestException as e:
            if not loop:
                raise
            print("error, will retry:", e, file=sys.stderr)
        if len(hits) == 100:
            continue  # more waiting, fetch the next page now
        if not loop:
            break
        print(time.strftime("%H:%M:%S"), "checked,", len(hits), "new alerts")
        time.sleep(300)  # check every 5 minutes

        
if __name__ == "__main__":
    main("--loop" in sys.argv)
