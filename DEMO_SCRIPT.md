# ARIXA demo script (5 minutes)

A rehearsed walk-through for judges: one story, three proofs (**it finds the attack**, **the times are
right**, **the evidence can be trusted**). Every step below uses files that ship in the repo.

---

## 10 minutes before

1. Start the dashboard from `src/`:
   ```powershell
   .\.venv\Scripts\Activate.ps1
   streamlit run app.py
   ```
2. Sidebar → **Delete** (empties the case), so the counters start at zero.
3. Back up the custody log so the tamper demo can be undone:
   ```powershell
   Copy-Item evidence\chain_of_custody.log $env:TEMP\custody_backup.log
   ```
4. Open `src\sample_uploads\` in Explorer, next to the browser, ready to drag.
5. Browser zoom 90–100 %, dark mode, other tabs closed, notifications off.
6. Keep the backup video open in another window (see the end of this file).

No internet is needed. The AI Copilot stays off unless `GEMINI_API_KEY` is set; do not depend on it live.

---

## The run

### 0:00 – 0:30 · The problem
**Say:** "After a breach, the evidence is scattered across servers: each has its own log format, its own
time zone and its own wrong clock. An analyst spends hours lining them up by hand, and one wrong
timestamp puts the attack in the wrong order. ARIXA rebuilds one trustworthy timeline in seconds."

### 0:30 – 1:30 · Drop the evidence
**Do:** drag `full_demo_auth.log` and `full_demo_access.log` onto **Add evidence**. Point at the
per-file table (time zone, skew, host), keep the defaults, click **Analyse 2 file(s)**.

**Say:** "Each file is hashed with SHA-256 and copied read-only before we read a single line. Every
timestamp goes to UTC with daylight saving and clock skew handled per file."

**Show (Overview):** 156 events, **21 alerts, 3 critical**, 3 parsing gaps. The **MITRE ATT&CK kill
chain** across the top, and the **attack graph** below it.

### 1:30 – 2:30 · The attack story
**Do:** open **Detections**. Walk down the list:

- 09:42 IST: 12 failed SSH logins, then `deploy` gets in (**successful brute force, CRITICAL**), reads
  `/etc/shadow`, adds user `sysupdate`, edits crontab.
- 10:30: 404 scan → SQL injection → upload → **web shell** `shell.php?cmd=…` (CRITICAL).
- 10:48: a login **from the web server's own IP** to `dbadmin`, 2 minutes after the web shell →
  **lateral movement**, then `pg_dump customers`.

**Do:** select one alert → **Investigate**. The Timeline filters to that IP; open one event to show the
**raw log line** it came from.

**Say:** "Every alert is a plain rule with a MITRE technique and links back to the exact raw lines.
No black box."

### 2:30 – 3:15 · The times are right
**Do:** open **Validation**. Show the scorecard: **3 / 3 scenarios, every expected alert found, 0 false
positives**. Scroll to the **clock proof**.

**Say:** "Our database server's clock was 3 minutes slow. In raw local time the attacker seems to log in
9 hours before breaking in: missed. Converted to UTC but without the skew fix it is still 2 minutes
early: missed. With the skew fix, 25 seconds after: detected. That is why time normalisation is the
heart of this tool."

### 3:15 – 4:15 · The evidence can be trusted (live tamper)
**Do:** **Evidence** → **Verify integrity**: all green, custody chain intact.

**Do (tamper an evidence copy), in a terminal in `src/`:**
```powershell
$copy = Get-ChildItem evidence -Filter "*full_demo_access.log" | Select-Object -First 1
Set-ItemProperty $copy.FullName -Name IsReadOnly -Value $false
Add-Content $copy.FullName '203.0.113.30 - - [10/Oct/2026:10:31:00 +0530] "GET /nothing-to-see HTTP/1.1" 200 1 "-" "-"'
```
Click **Verify integrity** again → that file shows **MISMATCH**.

**Do (tamper the custody log):** open `src\evidence\chain_of_custody.log` in Notepad, change one digit of
any `sha256` value, save. Click anywhere in the dashboard → the header chip turns red:
**"Custody log tampered (line N)"**.

**Say:** "Each custody entry is sealed into a SHA-256 hash chain. Change, delete or reorder one line and
every seal after it breaks, and we can say exactly where."

### 4:15 – 4:45 · Nothing hidden, report ready
**Do:** **Gaps**: lines the parser could not read (a journald JSON record, cut-off lines), each with a
reason. Then **Evidence** → **Export report** → open the PDF.

**Say:** "Nothing is dropped silently. The report carries the hashes, the custody chain status and the
timeline, ready for a case file."

### 4:45 – 5:00 · Close
**Say:** "One command, fully offline. 3 of 3 attack scenarios, zero false positives, zero false alarms
on 51,462 real Nginx requests, 23 automated tests on every push. ARIXA: one timeline you can trust."

---

## After the demo (undo the tamper)

```powershell
Copy-Item $env:TEMP\custody_backup.log evidence\chain_of_custody.log -Force
```
Then sidebar → **Delete** to remove the tampered evidence copy.

## If something goes wrong

| Problem | Fallback |
|---|---|
| Drag-and-drop does not work | Sidebar → **More: folder path or sample data** → **Reload sample scenarios** (87 events, 16 alerts) |
| Dashboard will not start | `python run.py demo`, then `python run.py validate` in the terminal |
| Laptop or projector fails | Play the backup video |

## Likely judge questions

| Question | Short answer |
|---|---|
| How is this different from Splunk / ELK? | Those collect and search logs. ARIXA is an offline forensic tool: evidence hashing and custody, time zone and clock-skew correction, explainable ATT&CK rules and a court-style report, on one laptop with no server. |
| How do you know the times are right? | IANA time zones with DST, per-file skew, ISO offsets used when a line carries one, and a validation run that proves the order with and without the fix. |
| What if the attacker edited the logs before you collected them? | We cannot undo that, and we say so. From the moment of collection, every change is detectable: file hashes plus the custody hash chain. |
| What if the clock skew is unknown? | Today the analyst enters it per file. Next step: estimate it automatically from events seen in two logs (same attacker IP, cause before effect). |
| Other log formats? | auth.log (classic and ISO), Nginx/Apache combined, rotated `.gz` copies. Anything else is listed as a parsing gap with a reason, never dropped. |
| False positives? | 0 on the three scenarios and 0 on 51,462 real Nginx requests; a naive 404 rule would have flagged 624 IPs there. |
| Can the AI make things up? | It only sees redacted data, every event ID it cites must exist or the answer is rejected, and its output is labelled for analyst verification. |

## Recording the backup video

Record the run above once it goes smoothly (Windows: **Win + Alt + R** starts and stops recording with
Xbox Game Bar). 1080p, voice on, under 5 minutes. Keep the file on the laptop **and** a USB stick.
