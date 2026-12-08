# Real VM evaluation: S3, S5, and S6

All scenario analysis uses the main pipeline defaults: 1-minute windows, a model trained on `normal_train.csv`, contamination 0.01, and the unchanged correlator settings.

Method detection means an alert overlaps the known scenario interval. For an instant event, the overlap interval is treated as one minute. If no alert overlaps, the first alert in the wider one-hour analysis window is shown, if present.

# S3 evaluation

Input: `data\raw\vm_s3.csv`. Defaults: 1-minute windows, contamination 0.01, and correlator MIN_SILENCE_WINDOWS unchanged.

## File summary

- Total rows: 560
- Time range (UTC): 2026-12-07T17:39:29.486869600+00:00 to 2026-12-07T17:58:40.459830300+00:00
- Rows per log source:
  - Sysmon: 554
  - Defender: 4
  - Security: 1
  - System: 1

## Methods

Selected rows: 20; analysis window 2026-12-07 17:28:35+00:00 through 2026-12-07 18:28:35+00:00 UTC.
Detection means an alert interval overlaps the known scenario interval. If one overlaps, the first-alert time is the earliest overlapping alert; otherwise it is the earliest alert in the selected window.

| Method | Detected | First alert time (UTC) | Delay from scenario start (minutes) | Evidence type |
|---|---|---|---:|---|
| A | no | n/a | n/a | none |
| B | no | n/a | n/a | none |
| C | yes | 2026-12-07T17:58:35.205129700+00:00 | 0.00 | log_cleared |
| C without AI | yes | 2026-12-07T17:58:35.205129700+00:00 | 0.00 | log_cleared |

## Correlator chains

- `chain-001` **MEDIUM-HIGH** (2/10), 2026-12-07T17:58:35.205129700+00:00 to 2026-12-07T17:58:35.295453500+00:00; evidence: log_cleared, log_cleared
  - 2026-12-07T17:58:35.205129700+00:00 `log_cleared`: The audit log was cleared.
Subject:
	Security ID:	S-1-5-21-517808425-1970622072-1465416805-1001
	Account Name:	18hus
	Domain Name:	LARVIS
	Logon ID:	0x6BF77
  - 2026-12-07T17:58:35.295453500+00:00 `log_cleared`: The System log file was cleared.

## S3 log-clear and Sysmon observations

Sysmon rows from the instant of the clear through 2026-12-07T18:03:35+00:00: 6.
Sysmon kept logging right after the clear: yes.
System 104 / Security 1102 rows within five minutes of the known clear time: 2.
- 2026-12-07T17:58:35.205129700+00:00 Security event 1102: The audit log was cleared.  Subject:  	Security ID:	S-1-5-21-517808425-1970622072-1465416805-1001  	Account Name:	18hus  	Domain Name:	LARVIS  	Logon ID:	0x6BF77
- 2026-12-07T17:58:35.295453500+00:00 System event 104: The System log file was cleared.

Correlator log_cleared evidence and risk level:
- chain-001: MEDIUM-HIGH (2/10).
  - 2026-12-07T17:58:35.205129700+00:00 The audit log was cleared.
Subject:
	Security ID:	S-1-5-21-517808425-1970622072-1465416805-1001
	Account Name:	18hus
	Domain Name:	LARVIS
	Logon ID:	0x6BF77
  - 2026-12-07T17:58:35.295453500+00:00 The System log file was cleared.

## Driver matches in full file

- Strong: 0
- Weak: 0

Strong match paths:
- None.

Weak match paths:
- None.

## Event IDs not listed in project instructions

Top 10 by count:

- Sysmon event 11: 189
- Sysmon event 3: 32
- Sysmon event 22: 29
- Sysmon event 13: 22
- Defender event 2000: 2
- Defender event 5007: 2
- Sysmon event 5: 2
- Sysmon event 12: 2

## HTML report

Generated [`report_real_s3.html`](report_real_s3.html) with an embedded event chart.

# S5 evaluation

Input: `data\raw\vm_s5.csv`. Defaults: 1-minute windows, contamination 0.01, and correlator MIN_SILENCE_WINDOWS unchanged.

## File summary

- Total rows: 2695
- Time range (UTC): 2026-12-07T17:39:28.620330+00:00 to 2026-12-07T17:54:54.589025600+00:00
- Rows per log source:
  - Security: 2184
  - Sysmon: 480
  - System: 27
  - Defender: 4

## Methods

Selected rows: 16; analysis window 2026-12-07 17:22:21+00:00 through 2026-12-07 18:22:51+00:00 UTC.
Detection means an alert interval overlaps the known scenario interval. If one overlaps, the first-alert time is the earliest overlapping alert; otherwise it is the earliest alert in the selected window.

| Method | Detected | First alert time (UTC) | Delay from scenario start (minutes) | Evidence type |
|---|---|---|---:|---|
| A | no | n/a | n/a | none |
| B | no | n/a | n/a | none |
| C | no | n/a | n/a | none |
| C without AI | no | n/a | n/a | none |

## Correlator chains

No chains were found.

## S5 benign service-restart check

Restart interval: 2026-12-07T17:52:21+00:00 to 2026-12-07T17:52:51+00:00 UTC.
Result: **PASS** - no method raised an alert during the short restart.
Methods alerting in that interval: none.
LOW-risk chains overlapping the restart (not MEDIUM+ alerts): 0.
Rows inside the 30-second restart interval: 56 (Security=50, Sysmon=6).
System 7036 service-state rows within two minutes of the restart: 0.
The supplied export contains no nearby System 7036 row confirming the service stop/start.

## Driver matches in full file

- Strong: 0
- Weak: 0

Strong match paths:
- None.

Weak match paths:
- None.

## Event IDs not listed in project instructions

Top 10 by count:

- Security event 5379: 2128
- Sysmon event 11: 189
- Sysmon event 3: 28
- Sysmon event 22: 24
- Sysmon event 13: 22
- Security event 4624: 20
- Security event 4672: 20
- Security event 5382: 8
- System event 16: 6
- System event 44: 6

## HTML report

Generated [`report_real_s5.html`](report_real_s5.html) with an embedded event chart.

# S6 evaluation

Input: `data\raw\vm_s6.csv`. Defaults: 1-minute windows, contamination 0.01, and correlator MIN_SILENCE_WINDOWS unchanged.

## File summary

- Total rows: 1490
- Time range (UTC): 2026-12-08T19:43:54.220047600+00:00 to 2026-12-08T19:53:16.617245300+00:00
- Rows per log source:
  - Security: 1176
  - Sysmon: 306
  - System: 8

## Methods

Selected rows: 11; analysis window 2026-12-08 19:15:05+00:00 through 2026-12-08 20:22:09+00:00 UTC.
Detection means an alert interval overlaps the known scenario interval. If one overlaps, the first-alert time is the earliest overlapping alert; otherwise it is the earliest alert in the selected window.

| Method | Detected | First alert time (UTC) | Delay from scenario start (minutes) | Evidence type |
|---|---|---|---:|---|
| A | no | n/a | n/a | none |
| B | no | n/a | n/a | none |
| C | no | n/a | n/a | none |
| C without AI | no | n/a | n/a | none |

## Correlator chains

No chains were found.

## S6 suspend-resume observation

Known suspended interval: 2026-12-08T19:45:05+00:00 through 2026-12-08T19:52:09+00:00 UTC.
Events from all sources inside the interval: 228.
Complete zero-event gap across all log sources: no.
Longest all-source event-free gap inside it: 2026-12-08T19:46:02.725704+00:00 to 2026-12-08T19:51:47.202332100+00:00 (344.48 seconds).
Rows per source inside the interval:
- Sysmon: 58
- System: 4
- Security: 166
- Defender: 0
- CodeIntegrity: 0
AI-flagged windows overlapping the interval: 2.
AI-flag periods overlapping the interval: 2.
Baseline B windows overlapping the interval: 0.
- AI-flag period: 2026-12-08T19:46:00+00:00 to 2026-12-08T19:47:00+00:00.
- AI-flag period: 2026-12-08T19:51:00+00:00 to 2026-12-08T19:52:00+00:00.
Correlator chains overlapping the interval: none.
Specific driver/service/Defender/log-clear/Sysmon-stop evidence within 15 minutes: none.
Specific driver-load matches within 15 minutes: 0.
No nearby Sysmon state/driver, System service/log-clear, Security log-clear, or Defender rows were found.
The tool did not output 'unexplained silence, no specific technique identified': AI anomaly windows occurred, but the correlator emitted no chain.

## Driver matches in full file

- Strong: 0
- Weak: 0

Strong match paths:
- None.

Weak match paths:
- None.

## Event IDs not listed in project instructions

Top 10 by count:

- Security event 5379: 1106
- Sysmon event 11: 106
- Sysmon event 22: 32
- Sysmon event 3: 31
- Security event 4799: 28
- Sysmon event 13: 27
- Security event 4798: 14
- Security event 4624: 11
- Security event 4672: 11
- Security event 5382: 4

## HTML report

Generated [`report_real_s6.html`](report_real_s6.html) with an embedded event chart.
