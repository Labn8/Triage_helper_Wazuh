# Sample Case Note: Executable File Dropped in a Commonly Abused Folder

> Sample from a lab environment. Names, addresses and IDs have been changed. The triage helper produces a draft; this version has been tidied and the analyst assessment added.

## Summary

| Field | Value |
|---|---|
| Time (UTC) | 2026-12-30 13:09:43 |
| Rule | 92213 (level 15) |
| Host | LAB-PC01 (192.0.2.10) |
| User | LAB-PC01\labuser |
| MITRE ATT&CK | T1105 Ingress Tool Transfer |

## Indicators

| Type | Value | Reputation |
|---|---|---|
| IP address | 192.0.2.10 | Private or lab address, no public reputation data |

## Event Details

| Field | Value |
|---|---|
| Source | Sysmon Event ID 11 (file created) |
| Process | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Process ID | 25592 |
| File created | `C:\Users\labuser\AppData\Local\Temp\__PSScriptPolicyTest_tfjmtojc.xrs.ps1` |

## Analyst Assessment

**Likely false positive, pending confirmation.** PowerShell normally creates a temporary `__PSScriptPolicyTest_*.ps1` file to check which script restrictions apply. This does not show that the PowerShell session itself was harmless.

- **Decision:** open
- **To confirm:** review the command line and parent process (Sysmon Event ID 1) before closing.

## Suggested Checklist: Malware or Endpoint Alert

- [ ] Confirm the alert and affected host
- [ ] Isolate the host from the network
- [ ] Collect process, hash and parent details
- [ ] Check hashes and domains against threat intelligence
- [ ] Search for the same indicators on other hosts
- [ ] Remove persistence and clean or reimage
- [ ] Document and close with lessons learned

## What to Check Next

- Look at events from the same host just before and after this alert
- Check whether the source also appears in other alerts
- Confirm whether this matches a scheduled lab test
