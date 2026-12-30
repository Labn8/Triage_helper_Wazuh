#Wazuh Triage Helper

A small Python script that reads alerts from a Wazuh indexer and writes a draft case note for each one, to speed up first-line SOC triage. It does not change anything in Wazuh or on any endpoint.

Features
Fetches alerts at or above a chosen rule level (default 7)
Writes one Markdown case note per alert to ~/soc-cases
Extracts IP addresses and SHA256 hashes
Optionally checks public IPs and hashes on VirusTotal and IP reputation on AbuseIPDB
Suggests a checklist based on the alert description
Lists MITRE ATT&CK IDs and techniques when the rule has them
Can run once, or check every 5 minutes
Requirements
Python 3
The requests library: pip install requests
A Wazuh account that can read wazuh-alerts-*
Network access to the Wazuh indexer (port 9200)
Usage

If port 9200 is not reachable from your computer but SSH is, open a tunnel and leave it running:

ssh -L 9200:127.0.0.1:9200 your_user@your_wazuh_server

In a second terminal, set the indexer address and run the script (Windows Command Prompt):

set WAZUH_INDEXER=https://127.0.0.1:9200
python triage_helper.py

Add --loop to keep checking every 5 minutes. Press Ctrl+C to stop.

Configuration
Environment variable	Purpose
WAZUH_INDEXER	Indexer URL
WAZUH_USER, WAZUH_PASS	Indexer login
MIN_LEVEL	Lowest rule level to fetch (default 7)
VT_API_KEY	VirusTotal API key (optional)
ABUSEIPDB_KEY	AbuseIPDB API key (optional)
Limitations
Built for a lab: TLS certificate verification is disabled because of Wazuh's self-signed certificate. Enable it before using this anywhere else.
Case notes are drafts. Verify them against the raw alert before acting.
Case notes can contain hostnames, usernames and IP addresses. Do not commit them.
With a VirusTotal key set, public IPs and file hashes are sent to VirusTotal. With an AbuseIPDB key set, public IPs are sent to AbuseIPDB.
