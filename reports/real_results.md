# Real VM evaluation

Input: `data\raw\vm_full.csv`. Defaults: 1-minute windows, contamination 0.01, and correlator MIN_SILENCE_WINDOWS unchanged.

## File summary

- Total rows: 8303
- Time range (UTC): 2026-12-06T15:49:32.365422+00:00 to 2026-12-06T17:10:14.809746300+00:00
- Rows per log source:
  - Security: 7312
  - Sysmon: 823
  - System: 142
  - Defender: 19
  - CodeIntegrity: 7

## Training split

- Normal period: 2026-12-05T19:21:40+00:00 to 2026-12-06T16:29:47+00:00.
- Excluded the first 10 minutes after activity_start as boot/install noise; cutoff: 2026-12-05T19:31:40+00:00.
- Rows excluded by the cutoff: 0.
- Remaining observed normal data: 2026-12-06T15:49:32.365422+00:00 to 2026-12-06T16:29:43.214070+00:00.
- First 70% split boundary by observed time: 2026-12-06T16:17:39.959475600+00:00.
- Training rows: 2511; held-out normal rows: 685.

## Held-out normal test

Held-out segment is the last 30% of the post-cutoff normal period. The first 10 minutes from activity_start were excluded as boot/install noise.

- Windows: 13 (0.22 hours; the real sample is small).
- Correlator chains at MEDIUM or higher: 0.

| Method | False-alarm windows | MEDIUM+ chains | Alerts per 24 hours |
|---|---:|---:|---:|
| A | 0 | 0 | 0.00 |
| B | 0 | 0 | 0.00 |
| C | 0 | 0 | 0.00 |

## S1 test

Test rows cover 2026-12-06T15:59:47+00:00 through 2026-12-06T17:20:13+00:00.

| Method | Detected | First alert time (UTC) | Delay from s1_start (minutes) |
|---|---|---|---:|
| A | no | n/a | n/a |
| B | yes | 2026-12-06T16:43:00+00:00 | 13.22 |
| C | yes | 2026-12-06T16:43:00+00:00 | 13.22 |
| C without AI | yes | 2026-12-06T16:43:00+00:00 | 13.22 |

## Sysmon and service-state observations around S1

Showing Sysmon event 4 and System service-state/install rows (7034, 7036, 7040, 7045) from 2026-12-06T15:59:47+00:00 to 2026-12-06T17:20:13+00:00.

| Time (UTC) | Log | Event ID | Message |
|---|---|---:|---|
| 2026-12-06T16:04:02.268865200+00:00 | System | 7040 | The start type of the Background Intelligent Transfer Service service was changed from demand start to auto start. |
| 2026-12-06T16:08:10.160108100+00:00 | System | 7040 | The start type of the Background Intelligent Transfer Service service was changed from auto start to demand start. |
| 2026-12-06T16:59:29.084083600+00:00 | System | 7034 | The Sysmon64 service terminated unexpectedly.  It has done this 1 time(s). |
| 2026-12-06T16:59:30.397987500+00:00 | System | 7040 | The start type of the Windows Modules Installer service was changed from auto start to demand start. |
| 2026-12-06T16:59:47.644314300+00:00 | System | 7040 | The start type of the Background Intelligent Transfer Service service was changed from demand start to auto start. |
| 2026-12-06T17:00:31.139562600+00:00 | System | 7040 | The start type of the IsolationSession service was changed from demand start to auto start. |
| 2026-12-06T17:01:01.504065200+00:00 | System | 7040 | The start type of the IsolationSession service was changed from auto start to demand start. |
| 2026-12-06T17:01:30.577090100+00:00 | System | 7040 | The start type of the IsolationSession service was changed from demand start to auto start. |
| 2026-12-06T17:02:00.636862100+00:00 | System | 7040 | The start type of the IsolationSession service was changed from auto start to demand start. |
| 2026-12-06T17:03:28.631386900+00:00 | System | 7040 | The start type of the IsolationSession service was changed from demand start to auto start. |
| 2026-12-06T17:04:02.648936300+00:00 | System | 7040 | The start type of the IsolationSession service was changed from auto start to demand start. |
| 2026-12-06T17:06:17.417454200+00:00 | System | 7040 | The start type of the Background Intelligent Transfer Service service was changed from auto start to demand start. |
| 2026-12-06T17:06:20.600623400+00:00 | System | 7040 | The start type of the IsolationSession service was changed from demand start to auto start. |
| 2026-12-06T17:06:50.643671400+00:00 | System | 7040 | The start type of the IsolationSession service was changed from auto start to demand start. |
| 2026-12-06T17:08:13.280665600+00:00 | System | 7045 | A service was installed in the system.<br><br>Service Name:  Sysmon64b<br>Service File Name:  C:\WINDOWS\Sysmon64b.exe<br>Service Type:  user mode service<br>Service Start Type:  auto start<br>Service Account:  LocalSystem |
| 2026-12-06T17:08:13.295925700+00:00 | System | 7045 | A service was installed in the system.<br><br>Service Name:  SysmonDrv<br>Service File Name:  C:\WINDOWS\SysmonDrv.sys<br>Service Type:  kernel mode driver<br>Service Start Type:  boot start<br>Service Account:   |
| 2026-12-06T17:08:13.557282800+00:00 | Sysmon | 4 | Sysmon service state changed:<br>UtcTime: 2026-12-06 17:08:13.556<br>State: Started<br>Version: 15.22<br>SchemaVersion: 4.91 |

Sysmon64 / Sysmon64b service-name evidence:
- 2026-12-06T16:59:29.084083600+00:00 (System 7034): The Sysmon64 service terminated unexpectedly.  It has done this 1 time(s).
- 2026-12-06T17:08:13.280665600+00:00 (System 7045): A service was installed in the system.  Service Name:  Sysmon64b Service File Name:  C:\WINDOWS\Sysmon64b.exe Service Type:  user mode service Service Start Type:  auto start Service Account:  LocalSystem
- 2026-12-06T17:08:13.562138200+00:00 (Sysmon 1): Process Create: RuleName: - UtcTime: 2026-12-06 17:08:13.404 ProcessGuid: {7d257cca-967d-6b15-ba02-000000000c00} ProcessId: 1828 Image: C:\Windows\Sysmon64b.exe FileVersion: 15.22 Description: System activity monitor Product: Sysinternals Sysmon Company: Sysinternals - www.sysinternals.com OriginalFileName: - CommandLine: C:\WINDOWS\Sysmon64b.exe CurrentDirectory: C:\WINDOWS\system32\ User: NT AUTHORITY\SYSTEM LogonGuid: {7d257cca-9461-6b15-e703-000000000000} LogonId: 0x3E7 TerminalSessionId: 0 IntegrityLevel: System Hashes: MD5=0E7D569469CCE6B1E8A6415AED72C577,SHA256=83D31F2478DC6716CFDBF69E5C384BF043072B5F0D8D7B2EEA365F709FDA4352,IMPHASH=5C31CFDE3181A762CA91D21902DEF1B4 ParentProcessGuid: {7d257cca-9460-6b15-0b00-000000000c00} ParentProcessId: 860 ParentImage: C:\Windows\System32\services.exe ParentCommandLine: C:\WINDOWS\system32\services.exe ParentUser: NT AUTHORITY\SYSTEM
- The export shows a Sysmon64-to-Sysmon64b service-name change in this window; see the termination and installation/start rows above.

## Driver matches in the full file

- Strong matches: 0
- Weak matches: 0

Every weak match path:
- None.

## Event IDs not listed in project instructions

Top 10 by count:

- Security event 5379: 6743
- Security event 4907: 242
- Sysmon event 11: 137
- Security event 4624: 114
- Security event 4672: 109
- Sysmon event 3: 67
- Security event 4799: 33
- Security event 5382: 21
- System event 7040: 18
- System event 112: 16

## Report

Generated [`report_real_full.html`](report_real_full.html) with the event chart.
