# EHS-SIA-PROJ-002 Investigation Triage Report
**Investigation Time Window:** `2026/10/07 15:00:00.000` to `2026/10/07 15:30:00.000`

---

## Environment Overview: Ellington Health Systems
### Accounts and Expected Clients

| Account | Department | Asset | Expected Client |
| --- | --- | --- | --- |
| jblake | Billing | `EHS-WS-01` | `10.20.1.21` |
| mthompson | Clinical | `EHS-WS-02` | `10.20.1.31` |
| amehta | Clinical | `EHS-CLIN-WS02` | `10.20.1.32` |
| emartinez | Clinical | `EHS-CLIN-WS02` | `10.20.1.22` |
| dbrooks | HR | `EHS-HR-WS01` | `10.20.1.41` |
| cbennett | Finance | `EHS-EXEC-WS01` | `10.20.1.51` |
| acarter | IT | `EHS-IT-WS01` | `10.20.1.61` |
| aokafor | IT | `EHS-IT-WS01` | `10.20.1.23` |
| apatel | Clinical | `EHS-WS-02` | `10.20.1.33` |

### Asset Inventory

| Asset | Address | Role |
| --- | --- | --- |
| `EHS-WS-01` | `10.20.0.11` | Windows billing |
| `EHS-WS-02` | `10.20.0.12` | Windows clinical |
| `EHS-CLIN-WS02` | `10.20.0.13` | Windows clinical |
| `EHS-HR-WS01` | `10.20.0.14` | Windows HR |
| `EHS-EXEC-WS01` | `10.20.0.15` | Windows executive |
| `EHS-IT-WS01` | `10.20.0.16` | Windows IT |
| `EHS-WEB-01` | `10.20.0.21` | Linux web service |
| `EHS-APP-01` | `10.20.0.22` | Linux application service |
| `EHS-FILE-01` | `10.20.0.23` | File service |
| `EHS-LOG-01` | `10.20.0.24` | Logical logging utility |

### Approved Changes

| Reference | Authorized Account | Activity |
| --- | --- | --- |
| `CHG-EHS-014` | aokafor | Helpdesk maintenance |
| `CHG-EHS-015` | acarter | Inventory task |
| `CHG-EHS-016` | acarter | Inventory task |
| `CHG-EHS-017` | acarter | Internal backup |
| `CHG-EHS-N00` through `CHG-EHS-N07` | Assigned workflow user | Approved synthetic application inventory |

---

## Phase 1
To kick things off, I wanted to start with a broad overview that covers the basics of what happened in the time window and within the scenario ID. This simple query gives a nice bird's eye view of the events and gives me a picture of where to focus my investigation:
```cql
scenario_id="EHS-SIA-PROJ-002"
| sort(field=@timestamp, order=asc, limit=2000)
| table([@timestamp, detection_id, training_severity, event_id, session_id, user_name, source_ip, asset_name, action, outcome])
```

### Results
Upon searching, we can see the results show us events from three people:

#### **AMEHTA**

| Time | Detection ID | Severity | Event ID | Session ID | User | Asset Name | Action | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:04:00.000` | `null` | `null` | `PC-00A` | `s-pc-a` | `amehta` | `10.20.1.32` | `EHS-CLIN-WS02` | `login` |
| `10-07-2026 15:05:00.000` | `null` | `null` | `PC-00M` | `s-pc-a` | `amehta` | `10.20.1.32` | `EHS-CLIN-WS02` | `mail_received` |
| `10-07-2026 15:06:00.000` | `null` | `null` | `PC-01` | `s-pc-a` | `amehta` | `10.20.1.32` | `EHS-CLIN-WS02` | `process_start` |
| `10-07-2026 15:06:10.000` | `null` | `null` | `PC-02` | `s-pc-a` | `amehta` | `10.20.1.32` | `EHS-CLIN-WS02` | `process_start` |
| `10-07-2026 15:06:15.000` | `null` | `null` | `PC-03` | `s-pc-a` | `amehta` | `10.20.1.32` | `EHS-CLIN-WS02` | `connection` |

Immediately, there's a few things we can note here that stand out:
* The Detection ID and Severity are `null`.
* The Event ID structure changes partway through the events.
* Regardless of the Event ID changing, the Session ID stays consistent (`s-pc-a`).
* The Source IP address is amehta's company-assigned IP (`10.20.1.32`).
* The Asset Name is amehta's company-assigned Asset (`EHS-CLIN-WS02`).
* Upon initial assessment, the sequence of events is suspicious:
  1. amehta logs in.
  2. amehta opens an email.
  3. Multiple processes start.
  4. A connection is established.
  * This sequence of events appears to be a phishing email that presumably launched a script creating an outbound connection. Further investigation is required to determine the exact information.

#### **EMARTINEZ**

| Time | Detection ID | Severity | Event ID | Session ID | User | Asset Name | Action | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:10:00.000` | `null` | `null` | `PC-04` | `s-pc-e` | `emartinez` | `10.20.1.22` | `EHS-CLIN-WS02` | `login` |
| `10-07-2026 15:11:00.000` | `null` | `null` | `PC-05` | `s-pc-e` | `emartinez` | `10.20.1.22` | `EHS-CLIN-WS02` | `application_access` |

At first glance, emartinez's events look benign in nature, but when we pair them with amehta's events, red flags are raised. Here's what we can note:
* The Detection ID and Severity are `null`.
* The Event IDs continue from amehta's (amehta's ends at `PC-03`, while emartinez's starts at `PC-04`).
* The Session ID isn't exactly the same as amehta's, but it follows a similar convention (`s-pc-e`).
* The Source IP is emartinez's company-assigned IP (`10.20.1.22`).
* The Asset Name is amehta's company-assigned Asset (`EHS-CLIN-WS02`).
* While there's only two events, they're worth noting:
  1. emartinez logs in.
  2. emartinez accessed an application.
  * This takes place minutes after a connection is established on amehta's workstation, and from this initial query, we don't yet know which application was accessed and what amehta's Destination IP was.
  * As of now, it appears the attacker might have pivoted from amehta's workstation to emartinez's account. Further investigation is required to determine this.

#### **DBROOKS**

| Time | Detection ID | Severity | Event ID | Session ID | User | Asset Name | Action | Outcome |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:30:00.000` | `null` | `null` | `EHS-SIA-PROJ-002-evt-001107` | `s-EHS-SIA-PROJ-002-b0157` | `dbrooks` | `10.20.1.41` | `EHS-HR-WS01` | `login` |

Currently, there's only one event tied to dbrooks. This one event is a simple login event, but there's a few things we can note about it that make it appear benign for now:
* The Detection ID and Severity are `null`.
* The Event ID is unrelated to the prior IDs from amehta and emartinez.
* The Session ID follows a different convention than the prior IDs.
* The Source IP is dbrooks' company-assigned IP (`10.20.1.41`).
* The Asset Name is dbrooks' company-assigned Asset (`EHS-HR-WS01`).

This is all of the information we currently have in relation to dbrooks. It currently doesn't appear to be tied to the current red flags, but further investigation will rule it out as we go.

---

## Phase 2
Now that we've gotten a good starting point and identified what looks suspicious at a quick glance and what needs more investigation, it's time to make a more targeted search. The first part of the potential attack chain is amehta downloading a file from an email, so we'll focus our search on file information:
```cql
scenario_id="EHS-SIA-PROJ-002"
| sort(field=@timestamp, order=desc, limit=2000)
| table([@timestamp, event_id, session_id, user_name, action, file_name, file_path, source_domain, process_name, process_id, parent_process_id])
```

### Results
#### **AMEHTA**

| Time | Event ID | Session ID | User | Action | File Name | File Path | Source Domain | Process Name | PID | PPID |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:04:00.000` | `PC-00A` | `s-pc-a` | `amehta` | `login` | `null` | `null` | `null` | `null` | `null` | `null` |
| `10-07-2026 15:05:00.000` | `PC-00M` | `s-pc-a` | `amehta` | `mail_received` | `referral_review.docx` | `null` | `referral-review[.]example` | `null` | `null` | `null` |
| `10-07-2026 15:06:00.000` | `PC-01` | `s-pc-a` | `amehta` | `process_start` | `referral_review.docx` | `null` | `null` | `WINWORD.EXE` | `p-pc-400` | `null` |
| `10-07-2026 15:06:10.000` | `PC-02` | `s-pc-a` | `amehta` | `process_start` | `null` | `null` | `null` | `powershell.exe` | `p-pc-401` | `p-pc-400` |
| `10-07-2026 15:06:15.000` | `PC-03` | `s-pc-a` | `amehta` | `connection` | `null` | `null` | `null` | `null` | `p-pc-401` | `null` |

When we look at this series of events with the relevant information, a bigger picture opens up. There's a few things of note:
* The Source Domain (`referral-review[.]example`) is unrelated to EHS. Receiving an email pertaining to referrals for a clinician is a major red flag.
* The email contained a file called `referral_review.docx`. This is unusual for a clinician to receive randomly, especially given the title.
* Immediately after receiving this email (one minute later), we get two processes starting:
  * First, we have `WINWORD.EXE`. While Word itself isn't a red flag, having it open immediately after downloading a document is suspicious.
  * Immediately after Word (10 seconds), we can see `powershell.exe` start up. There's no reasonable context for a clinician to be using PowerShell, especially directly after receiving an unsolicited email and opening the file.
* None of these events come with a File Path associated with them, which is odd.
* Five seconds after PowerShell activates, we can see a new network connection starting. This current query doesn't contain the Destination IP, so further investigation is required. Nonetheless, the timing is a major red flag.

#### **EMARTINEZ**

| Time | Event ID | Session ID | User | Action | File Name | File Path | Source Domain | Process Name | PID | PPID |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:10:00.000` | `PC-04` | `s-pc-e` | `emartinez` | `login` | `null` | `null` | `null` | `null` | `null` | `null` |
| `10-07-2026 15:11:00.000` | `PC-05` | `s-pc-e` | `emartinez` | `application_access` | `null` | `null` | `null` | `null` | `null` | `null` |

The current query doesn't relay very much information for emartinez's activity, and further investigation is required to rule it out. We still don't know which application was accessed, but we can note that:
* The timing is suspicious (three minutes and 15 seconds after amehta's activity).
* The Event IDs follow the same naming convention as the IDs for amehta's activity.
* The Session ID follows a similar naming convention to amehta's activity.

#### **DBROOKS**

| Time | Event ID | Session ID | User | Action | File Name | File Path | Source Domain | Process Name | PID | PPID |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:30:00.000` | `EHS-SIA-PROJ-002-evt-001107` | `s-EHS-SIA-PROJ-002-b0157` | `dbrooks` | `login` | `null` | `null` | `null` | `null` | `null` | `null` |

This new query doesn't reveal anything new for dbrooks, but we can note that:
* The Event ID and Session ID naming conventions are completely different from the other two.
* dbrooks' login happened nearly 20 minutes after the activity for amehta and emartinez.

As of now, I don't believe the activity tied to dbrooks is suspicious. Further queries should help rule this out.

---

## Phase 3
Now that we've gotten some additional context in relation to the file activity, it's time to take a closer look at network activity:
```cql
scenario_id="EHS-SIA-PROJ-002"
| sort(field=@timestamp, order=desc, limit=2000)
| table([@timestamp, event_id, session_id, user_name, action, asset_name, target_asset_name, application, source_ip, destination_ip, destination_port])
```

### Results
#### **AMEHTA**

| Time | Event ID | Session ID | User | Action | Asset | Target Asset | Application | Source IP | Destination IP | Destination Port |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:04:00.000` | `PC-00A` | `s-pc-a` | `amehta` | `login` | `EHS-CLIN-WS02` | `null` | `ehs_clinical` | `10.20.1.32` | `null` | `null` |
| `10-07-2026 15:05:00.000` | `PC-00M` | `s-pc-a` | `amehta` | `mail_received` | `EHS-CLIN-WS02` | `null` | `ehs_clinical` | `10.20.1.32` | `null` | `null` |
| `10-07-2026 15:06:00.000` | `PC-01` | `s-pc-a` | `amehta` | `process_start` | `EHS-CLIN-WS02` | `null` | `ehs_clinical` | `10.20.1.32` | `null` | `null` |
| `10-07-2026 15:06:10.000` | `PC-02` | `s-pc-a` | `amehta` | `process_start` | `EHS-CLIN-WS02` | `null` | `ehs_clinical` | `10.20.1.32` | `null` | `null` |
| `10-07-2026 15:06:15.000` | `PC-03` | `s-pc-a` | `amehta` | `connection` | `EHS-CLIN-WS02` | `null` | `ehs_clinical` | `10.20.1.32` | `198[.]51[.]100[.]21` | `443` |

When we look at the results for amehta, there isn't much to be expected for new results tied to the activity leading up to the final connection activity. But when we look at that network activity, we can see:
* There's a connection to an unrecognized public IP address (`198[.]51[.]100[.]21`).
* The connection was formed over port `443`.
  * This tells us that the communication is likely encrypted, which complicates things. We might be able to examine the asset to retrieve a digital certificate to decrypt the communications and use forensics to get a better idea of the activity on the system.

#### **EMARTINEZ**

| Time | Event ID | Session ID | User | Action | Asset | Target Asset | Application | Source IP | Destination IP | Destination Port |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:10:00.000` | `PC-04` | `s-pc-e` | `emartinez` | `login` | `EHS-CLIN-WS02` | `null` | `ehs_clinical` | `10.20.1.22` | `null` | `null` |
| `10-07-2026 15:11:00.000` | `PC-05` | `s-pc-e` | `emartinez` | `application_access` | `EHS-CLIN-WS02` | `EHS-APP-01` | `ehs_clinical` | `10.20.1.22` | `10.20.0.22` | `null` |

Looking at the activity on emartinez, we can note a couple more things:
* There are no ties outside of a similar Session ID to amehta.
  * The users share a workstation but signed in from their own respective IP addresses (`10.20.1.32` versus `10.20.1.22`).
  * The users are both clinical workers with presumably the same level of access to `EHS-APP-01`.
  * While the incremental Event IDs point toward a scripted log export order rather than actual lateral movement, emartinez's activity requires careful review to completely rule out credential abuse.

#### **DBROOKS**

| Time | Event ID | Session ID | User | Action | Asset | Target Asset | Application | Source IP | Destination IP | Destination Port |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:30:00.000` | `EHS-SIA-PROJ-002-evt-001107` | `s-EHS-SIA-PROJ-002-b0157` | `dbrooks` | `login` | `EHS-HR-WS01` | `null` | `ehs_hr` | `10.20.1.41` | `null` | `null` |

The activity for dbrooks looks benign in nature, and nothing is standing out. I believe the activity in the events for dbrooks is entirely unrelated to the incident at hand.

---

## Phase 4
Now that we've looked at file and network activity, it's time to check out the few remaining fields that can help clear things up and show us some relational aspects:
```cql
scenario_id="EHS-SIA-PROJ-002"
| sort(field=@timestamp, order=asc, limit=2000)
| table([@timestamp, event_id, session_id, user_name, source_ip, message_id, command_line, process_name, action])
```

### Results
#### **AMEHTA**

| Time | Event ID | Session ID | User | Source IP | Message ID | Command Line | Process Name | Action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:04:00.000` | `PC-00A` | `s-pc-a` | `amehta` | `10.20.1.32` | `null` | `null` | `null` | `login` |
| `10-07-2026 15:05:00.000` | `PC-00M` | `s-pc-a` | `amehta` | `10.20.1.32` | `M-PC-01` | `null` | `null` | `mail_received` |
| `10-07-2026 15:06:00.000` | `PC-01` | `s-pc-a` | `amehta` | `10.20.1.32` | `M-PC-01` | `null` | `WINWORD.EXE` | `process_start` |
| `10-07-2026 15:06:10.000` | `PC-02` | `s-pc-a` | `amehta` | `10.20.1.32` | `null` | `powershell.exe [synthetic referral automation]` | `powershell.exe` | `process_start` |
| `10-07-2026 15:06:15.000` | `PC-03` | `s-pc-a` | `amehta` | `10.20.1.32` | `null` | `null` | `null` | `connection` |

Looking at amehta's series of events with these extra fields, we can see a couple of relevant correlations:
* The Message ID (`M-PC-01`) ties the phishing email directly to the Word process that ran right after.
  * The Session IDs and Event IDs tie the following PowerShell event and connection events to this same initial execution chain.
* The command line reveals that PowerShell executed with a synthetic referral automation string (`powershell.exe [synthetic referral automation]`).
  * While it doesn't dump every underlying payload flag, it confirms that script execution was triggered directly off the document launch.

#### **EMARTINEZ**

| Time | Event ID | Session ID | User | Source IP | Message ID | Command Line | Process Name | Action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:10:00.000` | `PC-04` | `s-pc-e` | `emartinez` | `10.20.1.22` | `null` | `null` | `null` | `login` |
| `10-07-2026 15:11:00.000` | `PC-05` | `s-pc-e` | `emartinez` | `10.20.1.22` | `null` | `null` | `null` | `application_access` |

The additional fields here don't give us any new active execution indicators for emartinez.

#### **DBROOKS**

| Time | Event ID | Session ID | User | Source IP | Message ID | Command Line | Process Name | Action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `10-07-2026 15:30:00.000` | `EHS-SIA-PROJ-002-evt-001107` | `s-EHS-SIA-PROJ-002-b0157` | `dbrooks` | `10.20.1.41` | `null` | `null` | `null` | `login` |

The additional fields here don't give us any new information to go off of for dbrooks.

---

## Phase 5
Now that we've confirmed as much as we can with what's available to us, it's time to pool the information together and decide on escalation.

### What We Know
* Events related to dbrooks are benign and need no further investigation at this time.
* amehta received a phishing email from `referral-review[.]example`.
* This email contained the file `referral_review.docx`.
* One minute after receiving this email, `WINWORD.EXE` was initiated (`p-pc-400`). The Message ID (`M-PC-01`) links this process directly to the document received in the email.
* Ten seconds after the Word process started, PowerShell spawned (`p-pc-401`) with `p-pc-400` as its parent process, executing synthetic referral automation commands.
* Five seconds after PowerShell ran, an outbound network connection was initiated to `198[.]51[.]100[.]21` over port `443`. This event shares the exact same PID (`p-pc-401`) as the PowerShell process.
* The Event IDs move in incremental order through these events and into emartinez's events, which reflects script generation order rather than true operating system process ancestry.
* Three minutes and 45 seconds later, emartinez logs in from her assigned IP address (`10.20.1.22`) and accesses `EHS-APP-01` a minute after that.
* All of amehta's events fall under the same Session ID (`s-pc-a`).
* The Session ID for emartinez (`s-pc-e`) follows a similar naming convention, while dbrooks follows an entirely separate format (`s-EHS-SIA-PROJ-002-b0157`).
* None of these user accounts have any approved changes listed in the change reference documentation during this window.
* The entire malicious sequence for amehta took two minutes and ten seconds from login to outbound connection.

### What Remains Unknown
* Whether emartinez's workstation login and application access had any latent connection to amehta's compromise, or if it represents completely standard clinical shift transition traffic given their shared physical asset mapping.
* The full underlying script contents and execution parameters embedded inside the PowerShell command line beyond the basic synthetic header.
* The complete contents and payload structure of the downloaded `referral_review.docx` file.
* What specific actions, secondary payloads, or beaconing behavior occurred over the encrypted port `443` connection after the initial callback.
* Whether any sensitive patient medical records or internal data were successfully exfiltrated during the active session.
* Whether other clinical staff across Ellington Health Systems received identical phishing messages from `referral-review[.]example`.
* The precise overarching objective and adversary operator goals behind the simulation campaign.
* Whether any registry modifications, scheduled tasks, or other persistence mechanisms were established on `EHS-CLIN-WS02`.

### Recommendation
I recommend that we escalate this series of events for further investigation to handle the known compromise and address the remaining unknowns. Because we can confirm that amehta's clinical account, which presumably holds access to sensitive healthcare infrastructure, was successfully breached via a weaponized Word document and spawned an active external C2 connection, this requires immediate containment. I suggest isolating `EHS-CLIN-WS02`, revoking active sessions for amehta, pulling deeper endpoint artifact logs to verify persistence, and conducting a broader email gateway sweep for `referral-review[.]example` across the organization.
