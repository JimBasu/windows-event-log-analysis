# windows-event-log-analysis
Hands-on Blue Team &amp; SOC analysis lab filtering 33,900+ Windows Event Viewer logs to correlate Event IDs 4625 and 4624, decode status codes (0xC000006D / 0xC0000380), and map authentication telemetry to MITRE ATT&amp;CK T1110.

# Windows Event Viewer Lab: Authentication Log Analysis & SOC Triage

**Focus Area:** Host-Based Telemetry, Log Correlation & Incident Triage  
**Tools:** Windows Event Viewer (`eventvwr.msc`), XML Event ID Filtering  
**MITRE ATT&CK:** [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) | [T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/)

---

## 1. Executive Summary & Objective

In a Security Operations Center (SOC), authentication alerts rarely tell the full story on their own. Distinguishing between a genuine credential-stuffing or brute-force attack and a benign user typo requires correlating failed and successful logon events, verifying source IP addresses, and interpreting Windows Logon Types and hexadecimal status codes.

The objective of this lab was to simulate a controlled authentication sequence, isolate relevant telemetry from over 33,900 background Windows Security events, and perform a structured forensic triage to rule out malicious activity.

---

## 2. Lab Environment & Operational Security (OpSec)

* **Host Operating System:** Windows 11 Home/Pro (8 GB RAM)
* **Auditing Utility:** Windows Event Viewer (`eventvwr.msc` — Security Log)
* **Safety & Integrity Controls:**
  * **Read-Only Auditing:** Conducted entirely via non-intrusive log inspection without modifying local Group Policy (`secpol.msc`), audit policies, or Windows Registry keys.
  * **Lockout Prevention:** Capped failed sign-in generation at **2 attempts**, remaining safely below Windows 11's default account lockout threshold.
  * **PII & Host Sanitization:** All device hostnames, personal Microsoft account email addresses, and user Security Identifiers (SIDs) have been redacted (`[REDACTED]`) across screenshots and tables prior to publication.

---

## 3. Investigation Methodology

### Phase 1: Baseline Assessment & Telemetry Generation
1. Opened **Event Viewer** (`eventvwr.msc`) and inspected **Windows Logs -> Security**, establishing a baseline volume of **33,946** logged events (`20.00 MB`).
2. Locked the workstation (`Win + L`) and performed **two controlled failed Windows Hello PIN attempts** three seconds apart (`12:34:49` and `12:34:52`), followed four seconds later by a **valid sign-in** (`12:34:56`).

![Windows Logs Overview](images/01-windows-logs-overview.png)

### Phase 2: Noise Reduction via Event ID Filtering
With total Security log volume reaching **33,961** events, manual scrolling is impractical during live triage. Using **Filter Current Log...**, an Event ID filter (`4624, 4625`) was applied to isolate authentication telemetry—narrowing the dataset down to **1,099** relevant logon records and immediately exposing the `4625 -> 4625 -> 4624` sequence.

![Filtered Windows Security Log](images/02-filtered-security-log.png)

### Phase 3: Forensic Inspection & Event Correlation
Opened the **Event Properties** dialogs for both the `12:34:52` failure (`Event ID 4625`) and the `12:34:56` success (`Event ID 4624`) to extract process lineage, authentication packages, Logon Types, and hexadecimal failure codes.

| Event ID 4625 (Audit Failure) | Event ID 4624 (Audit Success) |
| :---: | :---: |
| ![Event 4625 Properties](images/03-event-4625-failure.png) | ![Event 4624 Properties](images/04-event-4624-success.png) |

---

## 4. Forensic Findings & Log Data

### Authentication Event Timeline

| Timestamp | Event ID | Keywords | Logon Type | Source IP | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `27/11/2026 12:34:49` | `4625` | Audit Failure | `2` (Interactive) | `127.0.0.1` | First failed local Windows Hello PIN attempt. |
| `27/11/2026 12:34:52` | `4625` | Audit Failure | `2` (Interactive) | `127.0.0.1` | Second failed local Windows Hello PIN attempt (+3s). |
| `27/11/2026 12:34:56` | `4624` | Audit Success | `11` (Cached Interactive) | `127.0.0.1` | Successful local sign-in with elevated token (+4s). |

### Event ID 4625 (Audit Failure) — Forensic Breakdown

| Field | Captured Value | SOC Forensic Interpretation |
| :--- | :--- | :--- |
| **Logged** | `27/11/2026 12:34:52` | Timestamp of the second failed authentication attempt. |
| **Computer** | `[REDACTED]` | Local Windows 11 host (`WORKGROUP`). |
| **Subject** | `SYSTEM` (`Logon ID: 0x3E7`) | Local Windows service reporting the failed logon event. |
| **Logon Type** | `2` | Interactive logon directly at the physical keyboard. |
| **Account Failed** | `NULL SID` (`-`) | Windows Hello PIN failed at the local credential provider before resolving a username. |
| **Failure Reason** | `An Error occured during Logon.` | General local authentication failure description. |
| **Status** | `0xC000006D` | `STATUS_LOGON_FAILURE` — bad username or authentication information. |
| **Sub Status** | `0xC0000380` | `STATUS_SMARTCARD_WRONG_PIN` — confirms an incorrect Windows Hello PIN rather than a password typo (`0xC000006A`). |
| **Caller Process** | `C:\Windows\System32\svchost.exe` (`0x8e4`) | Standard Windows service host processing the logon request. |
| **Source Network Address** | `127.0.0.1` (Port `0`) | Local loopback address, ruling out remote network or RDP brute-force activity. |
| **Logon Process / Package** | `User32` / `Negotiate` (`Key Length: 0`) | Standard Windows desktop logon interface and authentication negotiation package. |

### Event ID 4624 (Audit Success) — Forensic Breakdown

| Field | Captured Value | SOC Forensic Interpretation |
| :--- | :--- | :--- |
| **Logged** | `27/11/2026 12:34:56` | Successful sign-in recorded 4 seconds after the second `4625` failure. |
| **Computer / Workstation** | `[REDACTED]` | Local Windows 11 host (`WORKGROUP`). |
| **Subject** | `SYSTEM` (`Logon ID: 0x3E7`) | Local system context handling session creation. |
| **Logon Type** | `11` | Cached interactive logon—credentials verified locally without a domain controller. |
| **Elevated Token** | `Yes` (`Virtual Account: No`) | Confirms local administrator privileges under UAC split-token filtering (paired with Event ID `4672`). |
| **Impersonation Level** | `Impersonation` | Standard security context assigned to the authenticated user session. |
| **New Logon Account** | `[REDACTED]` (`Account Domain: MicrosoftAccount`) | Cloud-linked Microsoft account signing in locally. |
| **Logon ID / Linked Logon ID** | `0x9F9023F` / `0x9F90291` | Links the standard and elevated UAC split tokens created for the same sign-in. |
| **Process Information** | `C:\Windows\System32\svchost.exe` (`0x8e4`) | Matches the exact process ID from the `12:34:52` failure. |
| **Source Network Address** | `127.0.0.1` (Port `0`) | Confirms local physical keyboard origin rather than remote lateral movement. |
| **Logon Process / Package** | `User32` / `Negotiate` (`Key Length: 0`) | Matches the authentication path recorded in Event ID `4625`. |

---

## 5. SOC Triage Analysis & MITRE ATT&CK Mapping

### Triage Verdict: Benign True Negative (Local User Typo)
* **Ruling Out MITRE ATT&CK T1110 (Brute Force):** Although two `4625` failures occurred within three seconds, the **Source Network Address** (`127.0.0.1`), **Logon Process** (`User32`), and **Sub Status** (`0xC0000380` — wrong Windows Hello PIN) prove the attempts originated physically at the local console rather than from an automated external script.
* **Privilege & Session Verification:** The subsequent `4624` event confirmed a cached interactive logon (`Logon Type 11`) with an elevated UAC split token (`Elevated Token: Yes`), which Windows pairs with **Event ID 4672** (*Special privileges assigned to new logon*) whenever an administrator signs in.

### Contextualizing Windows Logon Types in Incident Response

| Logon Type | Name | Investigative Context |
| :--- | :--- | :--- |
| **Type 2** | Interactive | Physical keyboard/screen logon at the host (observed in `4625` failures). |
| **Type 11** | Cached Interactive | Local logon using cached credentials without contacting a Domain Controller (observed in `4624` success). |
| **Type 3** | Network | SMB file share access, PowerShell remoting, or `PsExec`—a primary **lateral movement** indicator when originating from an unexpected internal IP. |
| **Type 10** | RemoteInteractive | Remote Desktop Protocol (RDP) session—high-priority triage target if seen from external or unauthorized workstations. |

### SIEM Pipeline Relevance
In enterprise environments, Windows Security logs are forwarded directly into SIEM platforms such as **Microsoft Sentinel** or **Splunk**. Understanding how `4624`, `4625`, and `4672` link together via `Logon ID`, `Caller Process`, and `Sub Status` codes allows an analyst to write tighter detection rules and avoid alert fatigue from routine local sign-in errors.

---

## 6. Challenges Overcome & Lessons Learned

* **Hardware Bottleneck & Agile Lab Pivot:** I initially attempted to run this exercise inside a dedicated Windows 11 virtual machine, but allocating 4 GB of RAM on an 8 GB host laptop caused severe memory exhaustion (triggering a `ctfmon.exe` crash) and stalled the installation. Rather than losing momentum, I powered off the VM and executed the investigation safely via read-only inspection on the host machine.
* **Windows Hello PIN Telemetry Nuances:** Unlike traditional password failures—which display the targeted username and `Sub Status: 0xC000006A`—failed Windows Hello PIN attempts fail inside the local credential provider before username resolution, logging `Account Failed: NULL SID` and `Sub Status: 0xC0000380`. Recognizing this prevents misinterpreting `NULL SID` entries as malformed or suspicious authentication requests.

---

## 7. Next Steps

* Upgrade host laptop RAM to support concurrent Windows Server, Domain Controller, and SIEM virtual machines.
* Expand log analysis to **Sysmon** (`Event ID 1` Process Creation, `Event ID 3` Network Connection) and **Scheduled Task** persistence (`Event ID 4698` / MITRE ATT&CK `T1053.005`).

---

# 8. Lab Evidence 

<img width="940" height="488" alt="image" src="https://github.com/user-attachments/assets/1a87e902-83a6-4ca0-930c-3b635b8622fb" />
<img width="2752" height="1460" alt="Gemini_Generated_Image_m4pkn1m4pkn1m4pk" src="https://github.com/user-attachments/assets/bd233bf4-84fa-4f54-b2e7-
 8fb1e8722a27" />
 <img width="2752" height="1536" alt="Gemini_Generated_Image_m4pkn1m4pkn1m4pk (2)" src="https://github.com/user-attachments/assets/a5d2112b-22bc-48d7-9de8-e16d4eaae67a" />
<img width="2752" height="1536" alt="Gemini_Generated_Image_m4pkn1m4pkn1m4pk (1)" src="https://github.com/user-attachments/assets/4c044c2a-64ca-41f2-a8e9-a89025ac314c" />


