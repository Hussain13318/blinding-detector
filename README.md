Run with: venv\Scripts\python.exe src\cli.py

# Windows Security-Tool Blinding Detector

An offline Python forensic tool for reviewing Windows and Sysmon logs, checking driver hashes against LOLDrivers, detecting unusual monitoring silence, and building a timeline report. Its generator creates repeatable synthetic logs for testing without using real malware.

Run the synthetic log generator with `venv\Scripts\python.exe src\generator.py` after installing the dependencies listed in `requirements.txt`.
