import sys
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
S1_START = pd.Timestamp("2026-12-06T16:29:47Z")
RAW_DIR = ROOT / "data" / "raw"
sys.path.insert(0, str(Path(__file__).resolve().parent))

from correlator import MIN_SILENCE_WINDOWS
from detector import baseline_b, score_windows, train_model
from features import build_features
from parser import load_logs


def _delay_minutes(when):
    if when is None:
        return None
    return (when - S1_START).total_seconds() / 60


def _format_time(when):
    return when.isoformat() if when is not None else "not observed"


def _format_delay(when):
    delay = _delay_minutes(when)
    return f"{delay:.2f} minutes" if delay is not None else "n/a"


def _first_flagged_window(windows):
    flagged = windows.loc[windows["flag"]]
    return flagged.iloc[0]["window_start"] if not flagged.empty else None


def _first_flag_run(windows, required):
    rows = list(windows.itertuples(index=False))
    for index in range(len(rows) - required + 1):
        run = rows[index : index + required]
        if not all(bool(row.flag) for row in run):
            continue
        if any(
            run[position].window_start
            - run[position - 1].window_start
            != pd.Timedelta(minutes=1)
            for position in range(1, required)
        ):
            continue
        return run[-1].window_start
    return None


def _first_correlator_silence(windows, required):
    rows = list(windows.itertuples(index=False))
    for index in range(len(rows) - required + 1):
        run = rows[index : index + required]
        if not all(bool(row.flag) and row.sysmon == 0 for row in run):
            continue
        if any(
            run[position].window_start
            - run[position - 1].window_start
            != pd.Timedelta(minutes=1)
            for position in range(1, required)
        ):
            continue
        elapsed = [row.minutes_since_sysmon for row in run]
        if elapsed[-1] <= elapsed[0] or any(
            later < earlier for earlier, later in zip(elapsed, elapsed[1:])
        ):
            continue
        return run[-1].window_start
    return None


def main():
    events = load_logs(RAW_DIR / "vm_full.csv")
    training_events = load_logs(RAW_DIR / "normal_train.csv")
    training_features = build_features(training_events, window_minutes=1)
    model = train_model(training_features, contamination=0.01)

    features = build_features(events, window_minutes=1)
    scored = baseline_b(score_windows(model, features))
    after_s1 = scored.loc[scored["window_start"] >= S1_START].copy()

    first_ai = _first_flagged_window(after_s1)
    first_three = _first_flag_run(after_s1, MIN_SILENCE_WINDOWS)
    first_correlator_silence = _first_correlator_silence(
        after_s1, MIN_SILENCE_WINDOWS
    )
    baseline_rows = after_s1.loc[after_s1["b_flag"]]
    first_baseline = (
        baseline_rows.iloc[0]["window_start"]
        if not baseline_rows.empty
        else None
    )

    print("S1 raw AI flags by one-minute window (UTC)")
    print("window_start | minutes_since_sysmon | AI flag")
    for _, row in after_s1.iterrows():
        print(
            f"{row['window_start'].isoformat()} | "
            f"{row['minutes_since_sysmon']:.2f} | {bool(row['flag'])}"
        )

    print("\n1. First raw AI-flagged window")
    print(f"Time: {_format_time(first_ai)}")
    print(f"Delay from s1_start: {_format_delay(first_ai)}")

    print(f"\n2. First {MIN_SILENCE_WINDOWS}-consecutive-AI-flag moment")
    print(f"Time (third flagged window): {_format_time(first_three)}")
    print(f"Delay from s1_start: {_format_delay(first_three)}")
    print(
        "Correlator-qualified AI silence (quiet Sysmon and increasing "
        "minutes_since_sysmon): "
        f"{_format_time(first_correlator_silence)} "
        f"({_format_delay(first_correlator_silence)})"
    )

    print("\n3. Baseline B first alert")
    print(f"Time: {_format_time(first_baseline)}")
    print(f"Delay from s1_start: {_format_delay(first_baseline)}")

    print("\n4. Comparison")
    print(
        "The first raw AI flag was "
        f"{_format_delay(first_ai)} after S1 start; the first run of "
        f"{MIN_SILENCE_WINDOWS} consecutive AI flags was "
        f"{_format_delay(first_three)}; Baseline B first alerted after "
        f"{_format_delay(first_baseline)}."
    )


if __name__ == "__main__":
    main()
