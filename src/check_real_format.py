import contextlib
import io
import re
import sys
from pathlib import Path

import pandas as pd

from drivers import check_drivers
from parser import load_logs


KNOWN_EVENTS = {
    "Sysmon": {1, 4, 6, 16},
    "System": {7045, 7036, 104},
    "Security": {1102},
    "Defender": {5001, 5010, 5012},
    "CodeIntegrity": set(),
}
SHA256_PATTERN = re.compile(r"(?i)\bSHA256\s*=\s*([0-9a-f]{64})\b")


def _print_checks(loaded, frame=None):
    print("Checks:")
    print(f"  {'PASS' if loaded else 'FAIL'}: no crash")
    if frame is None:
        print("  FAIL: time is UTC and sorted (input unavailable)")
        print("  FAIL: Sysmon event 6 rows have image_loaded filled (input unavailable)")
        return False

    utc = isinstance(frame["time"].dtype, pd.DatetimeTZDtype) and str(
        frame["time"].dt.tz
    ) == "UTC"
    sorted_times = frame["time"].is_monotonic_increasing
    print(
        f"  {'PASS' if utc and sorted_times else 'FAIL'}: "
        f"time is UTC and sorted (UTC={utc}, sorted={sorted_times})"
    )
    event_six = frame.loc[
        (frame["log"] == "Sysmon") & (frame["event_id"] == 6)
    ]
    filled = event_six["image_loaded"].fillna("").astype(str).str.strip().ne("")
    all_filled = bool(filled.all())
    print(
        f"  {'PASS' if all_filled else 'FAIL'}: Sysmon event 6 rows have "
        f"image_loaded filled ({int(filled.sum())}/{len(event_six)})"
    )
    return utc and sorted_times and all_filled


def main():
    raw_dir = Path(__file__).resolve().parents[1] / "data" / "raw"
    input_path = raw_dir / "test.csv"
    frame = None

    try:
        frame = load_logs(input_path)
    except FileNotFoundError:
        print(f"FAIL: input file not found: {input_path}")
    except Exception as error:
        print(f"FAIL: could not load {input_path}: {type(error).__name__}: {error}")

    if frame is None:
        print("Dataset metrics unavailable; no input rows were read.")
        _print_checks(loaded=True)
        return 1

    print(f"Total rows: {len(frame)}")
    print("Rows per log source:")
    for source, count in frame["log"].value_counts(dropna=False).items():
        print(f"  {source}: {count}")

    print("10 most common (log, event_id) pairs:")
    pairs = frame.groupby(["log", "event_id"], dropna=False).size()
    for (source, event_id), count in pairs.sort_values(
        ascending=False, kind="stable"
    ).head(10).items():
        print(f"  ({source}, {event_id}): {count}")

    first_time = frame["time"].min()
    last_time = frame["time"].max()
    sysmon_times = frame.loc[frame["log"] == "Sysmon", "time"].sort_values()
    largest_gap = (
        sysmon_times.diff().dt.total_seconds().div(60).max()
        if len(sysmon_times) > 1
        else 0.0
    )
    print(f"Time range (UTC): first={first_time.isoformat()}, last={last_time.isoformat()}")
    print(f"Largest gap between Sysmon rows: {largest_gap:.2f} minutes")

    event_six = frame.loc[
        (frame["log"] == "Sysmon") & (frame["event_id"] == 6)
    ]
    image_filled = event_six["image_loaded"].fillna("").astype(str).str.strip().ne("")
    hash_filled = event_six["hashes"].fillna("").astype(str).map(
        lambda value: SHA256_PATTERN.search(value) is not None
    )
    print("Sysmon event 6 fields:")
    print(f"  image_loaded filled: {int(image_filled.sum())}/{len(event_six)}")
    print(f"  SHA256 in hashes: {int(hash_filled.sum())}/{len(event_six)}")

    event_one = frame.loc[
        (frame["log"] == "Sysmon") & (frame["event_id"] == 1)
    ]
    process_filled = event_one["process"].fillna("").astype(str).str.strip().ne("")
    print(
        f"Sysmon event 1 process filled: "
        f"{int(process_filled.sum())}/{len(event_one)}"
    )

    with contextlib.redirect_stdout(io.StringIO()):
        matches = check_drivers(frame)
    strong = [match for match in matches if match["strength"] == "strong"]
    weak = [match for match in matches if match["strength"] == "weak"]
    print(
        f"Driver matches: {len(strong)} strong, {len(weak)} weak"
    )
    print("Every weak match path:")
    if weak:
        for match in weak:
            print(f"  {match['image_loaded']}")
    else:
        print("  None")

    unknown = frame.loc[
        ~frame.apply(
            lambda row: int(row["event_id"])
            in KNOWN_EVENTS.get(str(row["log"]), set()),
            axis=1,
        )
    ]
    print("Event IDs not listed in project instructions (top 10):")
    if unknown.empty:
        print("  None")
    else:
        unknown_counts = unknown.groupby(["log", "event_id"], dropna=False).size()
        for (source, event_id), count in unknown_counts.sort_values(
            ascending=False, kind="stable"
        ).head(10).items():
            print(f"  ({source}, {event_id}): {count}")

    checks_passed = _print_checks(loaded=True, frame=frame)
    return 0 if checks_passed else 1


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    raise SystemExit(main())
