# Project: Windows Security-Tool Blinding Detector
Offline Python tool for digital forensics. It reads Windows/Sysmon logs,
checks drivers against LOLDrivers, finds unusual silence with Isolation
Forest, and builds a forensic timeline report. Python 3.10+. Libraries:
pandas, numpy, scikit-learn, matplotlib, jinja2, requests.

## Rules
- Keep code simple. Short functions. Comments in simple English.
- Never use real malware. Never invent results or numbers.
- All times are UTC.
- Do not claim accuracy from tiny data.
- Always run Python as venv\Scripts\python.exe

## Folders
data/raw, data/labeled, data/loldrivers, src, reports, README.md
src files: generator.py, parser.py, drivers.py, features.py, detector.py,
correlator.py, report.py, main.py

## Clean table (output of parser)
Columns: time, log, event_id, process, image_loaded, hashes, message
log is one of: Sysmon, System, Security, Defender, CodeIntegrity

## Events (verify each in Microsoft docs)
Sysmon: 1 process create, 4 Sysmon state changed, 6 driver loaded,
16 config changed
System: 7045 service installed, 7036 service state, 104 log cleared
Security: 1102 audit log cleared
Defender: 5001, 5010, 5012

## Scenarios
S0 normal, S1 Sysmon stopped, S2 Defender disabled, S3 logs cleared,
S4 fake bad-driver chain (7045 + Sysmon 6 with real LOLDrivers hash + silence)

## Detection
- Features per 1-minute window: events per log source, distinct processes,
  minutes since last Sysmon event, hour of day
- IsolationForest(n_estimators=200, contamination=0.01, random_state=42),
  trained on normal data only
- Baseline A: LOLDrivers rule only
- Baseline B: no Sysmon events for 10 minutes = alert
- Correlator window: 15 minutes
  - 7045 + Sysmon 6 + silence or service stop = HIGH
  - log cleared near silence = HIGH
  - silence alone = MEDIUM
  - known-bad hash alone = MEDIUM-HIGH
  - label every chain T1562.001
