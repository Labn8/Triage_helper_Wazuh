#!/usr/bin/env python3
"""Wazuh triage helper. Read-only: reads alerts, writes draft case notes."""
# Standard library: settings, pattern matching, arguments, JSON, delays, IP checks, file paths
import os, re, sys, json, time, ipaddress, pathlib
# requests makes the web calls; urllib3 is used underneath it
import requests, urllib3
# getpass asks for a password without showing it (where the terminal allows)
import getpass

# --- Settings ---
urllib3.disable_warnings()  # lab only: Wazuh uses a self-signed certificate
# Indexer address: use the environment variable if set, otherwise this computer (SSH tunnel)
INDEXER = os.environ.get("WAZUH_INDEXER", "https://127.0.0.1:9200")
# Login: read from environment variables, otherwise ask for it
AUTH = (os.environ.get("WAZUH_USER") or input("Wazuh username: "),
        os.environ.get("WAZUH_PASS") or getpass.getpass("Wazuh password: "))
VT_KEY = os.environ.get("VT_API_KEY")        # optional VirusTotal key
ABUSE_KEY = os.environ.get("ABUSEIPDB_KEY")  # optional AbuseIPDB key
MIN_LEVEL = int(os.environ.get("MIN_LEVEL", "7"))  # ignore alerts below this rule level
CASE_DIR = pathlib.Path.home() / "soc-cases"  # where case notes are saved
STATE = CASE_DIR / ".last_timestamp"          # remembers the last alert processed
CASE_DIR.mkdir(exist_ok=True)                 # create the folder if it is missing

# Patterns that find IPv4 addresses and SHA256 hashes in text
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")

# Suggested investigation steps for each type of alert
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
    """Get up to 100 alerts from the indexer, oldest first."""
    # Only alerts at or above the minimum level
    filters = [{"range": {"rule.level": {"gte": MIN_LEVEL}}}]
    # Sort by time, then ID, so every alert has a definite position
    body = {"size": 100,
            "sort": [{"@timestamp": "asc"}, {"id": "asc"}],
            "query": {"bool": {"filter": filters}}}
    if cursor:
        body["search_after"] = cursor  # continue after the last alert processed
    else:
        # First run: only look back one hour
        filters.append({"range": {"@timestamp": {"gt": "now-1h"}}})
    # Send the search; verify=False skips the certificate check (lab only)
    r = requests.post(f"{INDEXER}/wazuh-alerts-*/_search", json=body,
                      auth=AUTH, verify=False, timeout=60)
    r.raise_for_status()  # raise an error for replies such as 401 or 403
    return r.json()["hits"]["hits"]  # the list of matching alerts

def is_public(ip):
    """Return True if the address is a public internet address."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:  # not a valid address
        return False

def vt_lookup(kind, value):
    """Ask VirusTotal about an IP address or file hash."""
    if not VT_KEY:
        return "VirusTotal key not set"
    time.sleep(16)  # free tier allows about 4 requests a minute
    r = requests.get(f"https://www.virustotal.com/api/v3/{kind}/{value}",
                     headers={"x-apikey": VT_KEY}, timeout=30)
    if r.status_code == 404:
        return "not found on VirusTotal"
    if r.status_code != 200:
        return f"lookup failed ({r.status_code})"
    # Counts of how the scanning engines rated it
    s = r.json()["data"]["attributes"]["last_analysis_stats"]
    return f"{s.get('malicious', 0)} malicious, {s.get('suspicious', 0)} suspicious"

def abuse_lookup(ip):
    """Ask AbuseIPDB how likely an IP address is to be abusive."""
    if not ABUSE_KEY:
        return "AbuseIPDB key not set"
    # Consider reports from the last 90 days
    r = requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                     headers={"Key": ABUSE_KEY, "Accept": "application/json"}, timeout=30)
    if r.status_code != 200:
        return f"lookup failed ({r.status_code})"
    return f"abuse confidence {r.json()['data']['abuseConfidenceScore']}%"


def pick_checklist(desc):
    """Choose a checklist from keywords in the rule description."""
    d = desc.lower()  # make matching ignore capital letters
    if any(k in d for k in ("brute", "authentication fail", "logon fail", "multiple failed")):
        return "Suspected brute force"
    if any(k in d for k in ("powershell", "malware", "sysmon", "persistence", "scheduled task")):
        return "Malware or endpoint alert"
    return "General alert review"  # anything else


def build_note(a):
    """Turn one alert into the text of a Markdown case note."""
    rule = a.get("rule", {})    # details of the rule that fired
    agent = a.get("agent", {})  # details of the monitored machine
    dump = json.dumps(a)        # the whole alert as text, for searching
    ips = sorted(set(IP_RE.findall(dump)))         # unique IP addresses
    hashes = sorted(set(SHA256_RE.findall(dump)))  # unique SHA256 hashes
    mitre = rule.get("mitre", {})  # MITRE ATT&CK mapping, if any
    desc = rule.get("description", "unknown")
    checklist = pick_checklist(desc)
    # Build the note line by line, starting with the summary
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
    # Only public addresses are sent to the reputation services
    for ip in ips:
        if is_public(ip):
            lines.append(f"- IP {ip}: VirusTotal {vt_lookup('ip_addresses', ip)}; "
                         f"AbuseIPDB {abuse_lookup(ip)}")
        else:
            lines.append(f"- IP {ip}: private or lab address, no public reputation data")
    for h in hashes:
        lines.append(f"- SHA256 {h}: VirusTotal {vt_lookup('files', h)}")
    # Add the checklist as tick boxes, then space for your own decision
    lines += ["", f"## Suggested checklist: {checklist}"]
    lines += [f"- [ ] {step}" for step in CHECKLISTS[checklist]]
    lines += ["", "## What to check next",
              "- Look at events from the same host just before and after this alert",
              "- Check whether the source also appears in other alerts",
              "- Confirm whether this matches a scheduled lab test", "",
              "## Analyst decision (you fill this in)",
              "- Decision: escalate / contain / close", "- Reasoning:", "",
              # First 1500 characters of the original log (or of the whole alert)
              "## Raw alert (excerpt)", "```", (a.get("full_log") or dump)[:1500], "```"]
    return "\n".join(lines)  # join the lines into one block of text


def write_note(a):
    """Save the case note for one alert and return the file path."""
    # Timestamp made safe for a filename (no colons)
    stamp = re.sub(r"[^0-9A-Za-z]+", "-", str(a.get("@timestamp", "x")))[:19]
    # Time, rule, host and alert ID keep each filename unique
    name = f"{stamp}_rule{a.get('rule', {}).get('id', 'x')}_{a.get('agent', {}).get('name', 'x')}_{a.get('id', 'x')}.md"
    path = CASE_DIR / name
    path.write_text(build_note(a), encoding="utf-8")
    return path

def main(loop):
    """Fetch alerts and write notes, once or repeatedly."""
    # Load where we stopped last time, if anywhere
    cursor = json.loads(STATE.read_text()) if STATE.exists() else None
    while True:
        hits = []
        try:
            hits = fetch_alerts(cursor)
            for h in hits:
                print("wrote", write_note(h["_source"]))  # _source holds the alert itself
                cursor = h["sort"]                      # this alert's position
                STATE.write_text(json.dumps(cursor))    # save progress after each note
        except requests.RequestException as e:  # network or web errors
            if not loop:
                raise  # single run: stop and show the error
            print("error, will retry:", e, file=sys.stderr)
        if len(hits) == 100:
            continue  # more waiting, fetch the next page now
        if not loop:
            break
        # Shows the script is still running
        print(time.strftime("%H:%M:%S"), "checked,", len(hits), "new alerts")
        time.sleep(300)  # check every 5 minutes


# Start here when run as a script; --loop keeps it running
if __name__ == "__main__":
    main("--loop" in sys.argv)
