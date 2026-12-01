import json
import re
from pathlib import Path, PureWindowsPath

import pandas as pd


SHA256_PATTERN = re.compile(r"(?i)\bSHA256\s*=\s*([0-9a-f]{64})\b")
VALID_SHA256 = re.compile(r"(?i)[0-9a-f]{64}\Z")
BAD_HASHES = None
BAD_NAMES = None


def load_loldrivers():
    """Load known driver hashes and file names from the local data file."""
    path = Path(__file__).resolve().parents[1] / "data" / "loldrivers" / "drivers.json"
    with path.open(encoding="utf-8-sig") as file:
        records = json.load(file)
    if not isinstance(records, list) or not records:
        raise ValueError("LOLDrivers JSON must contain a non-empty list of records.")

    first_record = records[0]
    samples = first_record.get("KnownVulnerableSamples", [])
    first_sample = samples[0] if samples else None
    print("First LOLDrivers record:", first_record)
    print("First KnownVulnerableSamples item:", first_sample)

    bad_hashes = set()
    bad_names = set()
    name_fields = ("Filename", "OriginalFilename", "InternalName")
    for record in records:
        if not isinstance(record, dict):
            continue
        vulnerable_samples = record.get("KnownVulnerableSamples", [])
        if not isinstance(vulnerable_samples, list):
            continue
        for sample in vulnerable_samples:
            if not isinstance(sample, dict):
                continue
            sha256 = sample.get("SHA256")
            if isinstance(sha256, str) and VALID_SHA256.fullmatch(sha256):
                bad_hashes.add(sha256.lower())
            evidence = sample.get("ResearchEvidence", {})
            if not isinstance(evidence, dict):
                continue
            for field in name_fields:
                name = evidence.get(field)
                if isinstance(name, str) and name.strip():
                    bad_names.add(PureWindowsPath(name.strip()).name.lower())

    return bad_hashes, bad_names


def _get_bad_data():
    global BAD_HASHES, BAD_NAMES
    if BAD_HASHES is None or BAD_NAMES is None:
        BAD_HASHES, BAD_NAMES = load_loldrivers()
    return BAD_HASHES, BAD_NAMES


def _sha256(hashes):
    if not isinstance(hashes, str):
        return ""
    match = SHA256_PATTERN.search(hashes)
    return match.group(1).lower() if match else ""


def check_drivers(df):
    """Return matching Sysmon driver-load events."""
    bad_hashes, bad_names = _get_bad_data()
    matches = []
    for _, row in df.loc[
        (df["log"] == "Sysmon") & (df["event_id"] == 6)
    ].iterrows():
        image_loaded = row.get("image_loaded", "")
        if not isinstance(image_loaded, str):
            image_loaded = ""
        sha256 = _sha256(row.get("hashes", ""))
        file_name = PureWindowsPath(image_loaded).name.lower()

        if sha256 and sha256 in bad_hashes:
            match_type = "hash"
            strength = "strong"
        elif file_name and file_name in bad_names:
            match_type = "name"
            strength = "weak"
        else:
            continue

        clues = []
        normalized_path = image_loaded.replace("/", "\\").casefold()
        driver_directory = "c:\\windows\\system32\\drivers\\"
        if image_loaded and not normalized_path.startswith(driver_directory):
            clues.append("loaded outside C:\\Windows\\System32\\drivers\\")
        if not sha256:
            clues.append("no hash found")
        matches.append(
            {
                "time": row["time"],
                "image_loaded": image_loaded,
                "sha256": sha256,
                "match_type": match_type,
                "strength": strength,
                "clues": clues,
            }
        )
    return matches


def baseline_a(df):
    """Return only strong hash-match alerts for Baseline A."""
    return [
        match for match in check_drivers(df) if match["strength"] == "strong"
    ]


def main():
    from parser import load_logs

    raw_dir = Path(__file__).resolve().parents[1] / "data" / "raw"
    for path in sorted(raw_dir.glob("*.csv")):
        matches = check_drivers(load_logs(path))
        strong = sum(match["strength"] == "strong" for match in matches)
        weak = sum(match["strength"] == "weak" for match in matches)
        print(f"{path.name}: {strong} strong matches, {weak} weak matches")


if __name__ == "__main__":
    main()
