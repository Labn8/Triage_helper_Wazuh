# Wazuh Triage Helper

A small Python script that reads alerts from a Wazuh indexer and writes a draft case note for each one, to speed up first-line SOC triage. It does not change anything in Wazuh or on any endpoint.



## Contents



1\. About this tool - wazuh-triage-helper

2\. Triage script - triage\_helper.py

3\. Sample case note - samples/sample-case-note.md



## How It Works

```mermaid

flowchart LR

&#x20;   A\[Sysmon] --> B\[Wazuh agent]

&#x20;   B --> C\[Wazuh server and indexer]

&#x20;   C --> D\[Triage helper]

&#x20;   D --> E\[Draft case note]

```

## Features

* Fetches alerts at or above a chosen rule level (default 7)
* Writes one Markdown case note per alert to `\\\\\\\~/soc-cases`
* Extracts IP addresses and SHA256 hashes
* Optionally checks public IPs and hashes on VirusTotal and IP reputation on AbuseIPDB
* Suggests a checklist based on the alert description
* Lists MITRE ATT\&CK IDs and techniques when the rule has them
* Can run once, or check every 5 minutes

## 

## Requirements

* Python 3
* The `requests` library: `pip install requests`
* A Wazuh account that can read `wazuh-alerts-\\\\\\\*`
* Network access to the Wazuh indexer (port 9200)

## 

## Usage

If port 9200 is not reachable from your computer but SSH is, open a tunnel and leave it running:

```
ssh -L 9200:127.0.0.1:9200 your\\\\\\\_user@your\\\\\\\_wazuh\\\\\\\_server
```

In a second terminal, set the indexer address and run the script (Windows Command Prompt):

```
set WAZUH\\\\\\\_INDEXER=https://127.0.0.1:9200
python triage\\\\\\\_helper.py
```

Add `--loop` to keep checking every 5 minutes. Press Ctrl+C to stop.

## 

## Configuration

|Environment variable|Purpose|
|-|-|
|`WAZUH\\\\\\\_INDEXER`|Indexer URL|
|`WAZUH\\\\\\\_USER`, `WAZUH\\\\\\\_PASS`|Indexer login|
|`MIN\\\\\\\_LEVEL`|Lowest rule level to fetch (default 7)|
|`VT\\\\\\\_API\\\\\\\_KEY`|VirusTotal API key (optional)|
|`ABUSEIPDB\\\\\\\_KEY`|AbuseIPDB API key (optional)|

## 

## Limitations

* Built for a lab: TLS certificate verification is disabled because of Wazuh's self-signed certificate. Enable it before using this anywhere else.
* Case notes are drafts. Verify them against the raw alert before acting.
* Case notes can contain hostnames, usernames and IP addresses. Do not commit them.
* With a VirusTotal key set, public IPs and file hashes are sent to VirusTotal. With an AbuseIPDB key set, public IPs are sent to AbuseIPDB.





## What I Learned

* Using an SSH tunnel to reach the Wazuh indexer when port 9200 was not reachable directly.
* Paging through alerts carefully so that none are skipped or overwritten.
* Reading a high-severity Sysmon alert and recognising a likely false positive.
* Keeping credentials and sensitive log data out of a repository.

