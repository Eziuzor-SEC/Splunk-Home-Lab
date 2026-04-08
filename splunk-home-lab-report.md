# Splunk Home Lab — Credential Access Investigation

**Lab ID:** SPLUNK-001  
**Category:** SIEM Threat Hunting  
**Platform:** Splunk Enterprise 10.2.2  
**Dataset:** Windows Vault Credential Access (OTRF Security Datasets)  
**Analyst:** Michael Eziuzor  
**Date:** April 2026  

---

## 1. Lab Overview

This lab documents a hands-on Splunk investigation of a Windows Credential 
Vault harvesting attack. The lab covers the full SOC analyst workflow 
including log ingestion, threat hunting using SPL queries, alert creation, 
and SOC dashboard development.

**Objective:** Identify and document attacker activity within a Windows 
endpoint dataset using Splunk as the SIEM platform.

---

## 2. Environment Setup

- **Platform:** Splunk Enterprise 10.2.2 (Free License)
- **Host OS:** Windows 11
- **Dataset:** psh_windows_vault_web_credentials (OTRF Security Datasets)
- **Dataset Type:** JSON — Windows Security and Sysmon event logs
- **Total Events Ingested:** 120 events
- **Unique Event IDs:** 13

---

## 3. Dataset Overview

| Event ID | Count | Description |
|----------|-------|-------------|
| 10 | 59 | Process access |
| 12 | 30 | Registry key created/deleted |
| 13 | 12 | Registry value set |
| 4658 | 4 | Handle to object closed |
| 7 | 4 | Image loaded into process |
| 4656 | 2 | Handle to object requested |
| 4663 | 2 | Object access attempt |
| 4690 | 2 | Handle duplicated |
| 11 | 1 | File created |
| 1102 | 1 | Audit log cleared |
| 5381 | 1 | Vault credentials read |

---

## 4. Threat Hunting — SPL Queries

### 4.1 Dataset Overview

index=* | head 100

Initial review of ingested data to understand available fields and 
event structure.

### 4.2 Event ID Breakdown

index=* | stats count by EventID | sort -count

Identified 13 unique Event IDs across 120 events. EventID 10 
(process access) dominated with 59 occurrences.

### 4.3 Account Identification

index=* | stats count by SubjectUserName | sort -count

Identified single active account: **wardog** — 12 attributed events.

### 4.4 Wardog Activity Timeline

index=* SubjectUserName=wardog
| table _time, EventID, Channel, Message, ObjectName
| sort _time

Revealed PowerShell accessing Security channel objects and registry keys.

### 4.5 Vault and Credential Access

index=*
| table _time, EventID, Channel, Message, ObjectName, SourceImage
| search Message="vault" OR Message="credential"
OR ObjectName="vault"
| sort _time

Confirmed PowerShell loaded vaultcli.dll and vault credentials 
were successfully read.

### 4.6 Confirmed Credential Theft

index=* EventID=5381
| table _time, SubjectUserName, Message

**Result:** EventID 5381 confirmed — wardog enumerated and read 
stored vault credentials at 2020-10-28 08:19:09.

---

## 5. Investigation Findings

### Attack Narrative

An attacker operating under account **wardog** on host **WORKSTATION5** 
(lab-win10) executed a Windows Credential Vault harvesting attack using 
PowerShell on October 28, 2020 at 08:19 AM.

**Attack Chain:**

| Time | Event ID | Activity |
|------|----------|----------|
| 08:19:09 | 7 | PowerShell loaded vaultcli.dll |
| 08:19:09 | 4663 | PowerShell accessed Session Manager registry |
| 08:19:09 | 4658 | Object handle closed by PowerShell |
| 08:19:09 | 5381 | Vault credentials successfully read |
| 08:19:03 | 1102 | Audit log cleared to cover tracks |

**Tools Used by Attacker:** Windows PowerShell with vaultcli.dll

**Impact:** Stored credentials from the Windows Credential Vault 
were successfully enumerated and read by the attacker. The audit 
log was subsequently cleared to hinder forensic investigation.

---

## 6. Alert Created

**Alert Name:** Windows Credential Vault Access Detected

**SPL Query:**

index=* EventID=5381

**Alert Type:** Real-time  
**Trigger:** Number of results greater than 0  
**Purpose:** Fires immediately when any account enumerates stored 
vault credentials — indicating potential credential harvesting activity.

---

## 7. Dashboard

**Dashboard Name:** SOC Home Lab — Credential Access Investigation

**Panels:**
- Event ID Breakdown — bar chart of all event types in dataset
- Credential Vault Enumeration Detected — count of EventID 5381
- Affected Hosts/Systems — pie chart of impacted hosts
- Top Users Accessing Credential Vault — wardog identified
- Attack Timeline — Wardog Activity — chronological event table

---

## 8. Recommendations

- Monitor and alert on EventID 5381 across all endpoints
- Restrict PowerShell execution via application control policies
- Implement LSASS and Credential Vault access auditing
- Enable PowerShell script block logging
- Forward all endpoint logs to SIEM for centralised monitoring
- Investigate any use of vaultcli.dll outside of known legitimate processes

---

## 9. MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Credentials from Password Stores | T1555 |
| Windows Credential Manager | T1555.004 |
| Clear Windows Event Logs | T1070.001 |
| PowerShell | T1059.001 |

---

**Verdict:** Confirmed Credential Harvesting Attack  
**Analyst:** Michael Eziuzor | github.com/Eziuzor-SEC  
**Platform:** Splunk Enterprise 10.2.2  
**Date:** April 2026
