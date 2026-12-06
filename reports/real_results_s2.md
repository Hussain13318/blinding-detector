# Real VM evaluation - S2 Defender

Input: `data\raw\vm_s2.csv`. Defaults: 1-minute windows, contamination 0.01, and correlator MIN_SILENCE_WINDOWS unchanged.

## File summary

- Total rows: 12415
- Time range (UTC): 2026-12-06T15:49:32.365422+00:00 to 2026-12-06T17:37:57.644983600+00:00
- Rows per log source:
  - Security: 10713
  - Sysmon: 1532
  - System: 142
  - Defender: 21
  - CodeIntegrity: 7

## S2 methods

Test rows: 5081 from 2026-12-06 17:01:29+00:00 through 2026-12-06 18:06:30+00:00.
When an alert overlaps S2, the reported first alert is the earliest such alert; otherwise it is the earliest alert in the wider analysis window.

| Method | Detected | First alert time (UTC) | Delay from s2_start (minutes) | Evidence for alert overlapping S2 |
|---|---|---|---:|---|
| A | no | n/a | n/a | none |
| B | no | n/a | n/a | none |
| C | yes | 2026-12-06T17:31:30.559888800+00:00 | 0.03 | Defender event |

## AI and silence observation

- Isolation Forest flagged windows overlapping the S2 interval: 0.
- AI-flag periods overlapping the S2 interval: 0.
- AI-flag periods earlier in the selected analysis window: 3.
- Baseline B windows overlapping the S2 interval: 0.

No AI or silence flags were observed in the interval.
- Earlier AI flag period outside S2: 2026-12-06T17:01:00+00:00 to 2026-12-06T17:05:00+00:00.
- Earlier AI flag period outside S2: 2026-12-06T17:06:00+00:00 to 2026-12-06T17:07:00+00:00.
- Earlier AI flag period outside S2: 2026-12-06T17:08:00+00:00 to 2026-12-06T17:09:00+00:00.

## Correlator alert from Defender event

Chain `chain-002`: **MEDIUM**, score 2/10.
- Alert from Defender event without silence: yes.
- Evidence:
  - 2026-12-06T17:31:30.559888800+00:00 `defender_disabled`: Microsoft Defender Antivirus Real-time Protection scanning for malware and other potentially unwanted software was disabled.

## Defender rows near S2

| Time (UTC) | Event ID | Message |
|---|---:|---|
| 2026-12-06T17:07:03.734287200+00:00 | 5007 | Microsoft Defender Antivirus Configuration has changed. If this is an unexpected event you should review the settings as this may be the result of malware.<br> 	Old value: HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection = 0x1<br> 	New value: HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtection = 0x4 |
| 2026-12-06T17:07:03.734341800+00:00 | 5007 | Microsoft Defender Antivirus Configuration has changed. If this is an unexpected event you should review the settings as this may be the result of malware.<br> 	Old value: HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtectionSource = 0x5<br> 	New value: HKLM\SOFTWARE\Microsoft\Windows Defender\Features\TamperProtectionSource = 0x2 |
| 2026-12-06T17:31:30.559888800+00:00 | 5001 | Microsoft Defender Antivirus Real-time Protection scanning for malware and other potentially unwanted software was disabled. |

## Driver matches

- Strong: 0
- Weak: 0
- Every weak match path:
  - None.

## Event IDs not listed in project instructions

Top 10 by count:

- Security event 5379: 10107
- Sysmon event 3: 417
- Security event 4907: 242
- Sysmon event 11: 140
- Security event 4624: 125
- Security event 4672: 120
- Security event 4799: 33
- Security event 5382: 25
- Sysmon event 22: 19
- Sysmon event 13: 18

## HTML report

[`report_real_s2.html`](report_real_s2.html) charts the supplied S2 interval only. It renders without a silent-period span while Sysmon continues logging.

Selected S2 window: 2026-12-06T17:01:29+00:00 to 2026-12-06T18:06:30+00:00.
