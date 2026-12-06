import contextlib
import io
import re
import sys
from pathlib import Path

import pandas as pd

from correlator import alerts, find_chains
from detector import baseline_b, merge_periods, score_windows, train_model
from drivers import check_drivers
from features import build_features
from parser import load_logs
from report import make_report


ROOT = Path(__file__).resolve().parents[1]
INPUT_PATH = ROOT / "data" / "raw" / "vm_full.csv"
ACTIVITY_START = pd.Timestamp("2026-12-05T19:21:40Z")
S1_START = pd.Timestamp("2026-12-06T16:29:47Z")
S1_END = pd.Timestamp("2026-12-06T16:50:13Z")
KNOWN_EVENTS = {
    "Sysmon": {1, 4, 6, 16},
    "System": {7045, 7036, 104},
    "Security": {1102},
    "Defender": {5001, 5010, 5012},
    "CodeIntegrity": set(),
}
SERVICE_PATTERN = re.compile(r"(?i)\bSysmon64b?\b")


def _feature_pipeline(events, model):
    features = build_features(events, window_minutes=1)
    scored = score_windows(model, features)
    scored = baseline_b(scored)
    with contextlib.redirect_stdout(io.StringIO()):
        driver_matches = check_drivers(events)
    chains = find_chains(
        events,
        scored,
        driver_matches,
        merge_periods(scored, "flag"),
        window_minutes=15,
    )
    return scored, driver_matches, chains


def _interval(start, end):
    start = pd.to_datetime(start, utc=True)
    end = pd.to_datetime(end, utc=True)
    if end <= start:
        end = start + pd.Timedelta(minutes=1)
    return start, end


def _overlap(first_start, first_end, second_start, second_end):
    first_start, first_end = _interval(first_start, first_end)
    second_start, second_end = _interval(second_start, second_end)
    return first_start < second_end and first_end > second_start


def _method_alerts(events, features, driver_matches, chains):
    methods = {}
    strong_matches = [
        match for match in driver_matches if match.get("strength") == "strong"
    ]
    methods["A"] = [
        _interval(match["time"], pd.to_datetime(match["time"], utc=True) + pd.Timedelta(minutes=1))
        for match in strong_matches
    ]
    methods["B"] = merge_periods(features, "b_flag")
    methods["C"] = [
        _interval(chain["start"], chain["end"])
        for chain in alerts(chains)
    ]
    return methods


def _window_predictions(features, intervals):
    starts = features["window_start"]
    ends = starts + pd.Timedelta(minutes=1)
    predicted = pd.Series(False, index=features.index, dtype=bool)
    for start, end in intervals:
        start, end = _interval(start, end)
        predicted |= (starts < end) & (ends > start)
    return predicted


def _first_alert(intervals):
    return min((start for start, _ in intervals), default=None)


def _duration_hours(features):
    if features.empty:
        return 0.0
    return len(features) / 60


def _write_normal_results(events, model, lines):
    features, matches, chains = _feature_pipeline(events, model)
    method_intervals = _method_alerts(events, features, matches, chains)
    hours = _duration_hours(features)
    lines.extend(
        [
            "## Held-out normal test",
            "",
            "Held-out segment is the last 30% of the post-cutoff normal period. The first 10 minutes from activity_start were excluded as boot/install noise.",
            "",
            f"- Windows: {len(features)} ({hours:.2f} hours; the real sample is small).",
            f"- Correlator chains at MEDIUM or higher: {len(alerts(chains))}.",
            "",
            "| Method | False-alarm windows | MEDIUM+ chains | Alerts per 24 hours |",
            "|---|---:|---:|---:|",
        ]
    )
    for method in ("A", "B", "C"):
        intervals = method_intervals[method]
        predicted = _window_predictions(features, intervals)
        chains_count = len(alerts(chains)) if method == "C" else 0
        rate = len(intervals) * 24 / hours if hours else 0
        lines.append(
            f"| {method} | {int(predicted.sum())} | {chains_count} | {rate:.2f} |"
        )
    return features, matches, chains


def _s1_results(events, model, lines):
    lower = S1_START - pd.Timedelta(minutes=30)
    upper = S1_END + pd.Timedelta(minutes=30)
    test_events = events.loc[
        (events["time"] >= lower) & (events["time"] <= upper)
    ].copy()
    features, matches, chains = _feature_pipeline(test_events, model)
    methods = _method_alerts(test_events, features, matches, chains)

    without_ai_features = features.copy()
    without_ai_features["flag"] = False
    without_ai_chains = find_chains(
        test_events,
        without_ai_features,
        matches,
        merge_periods(without_ai_features, "b_flag"),
        window_minutes=15,
    )
    methods["C without AI"] = [
        _interval(chain["start"], chain["end"])
        for chain in alerts(without_ai_chains)
    ]

    lines.extend(
        [
            "## S1 test",
            "",
            f"Test rows cover {lower.isoformat()} through {upper.isoformat()}.",
            "",
            "| Method | Detected | First alert time (UTC) | Delay from s1_start (minutes) |",
            "|---|---|---|---:|",
        ]
    )
    for method in ("A", "B", "C", "C without AI"):
        intervals = methods[method]
        detected = any(
            _overlap(start, end, S1_START, S1_END)
            for start, end in intervals
        )
        first = _first_alert(intervals)
        delay = (
            (first - S1_START).total_seconds() / 60 if first is not None else None
        )
        delay_text = f"{delay:.2f}" if delay is not None else "n/a"
        lines.append(
            f"| {method} | {'yes' if detected else 'no'} | "
            f"{first.isoformat() if first is not None else 'n/a'} | "
            f"{delay_text} |"
        )
    return test_events, features, chains, methods


def _event_observations(events, lines):
    window_start = S1_START - pd.Timedelta(minutes=30)
    window_end = S1_END + pd.Timedelta(minutes=30)
    relevant = events.loc[
        events["time"].between(window_start, window_end)
        & (
            ((events["log"] == "Sysmon") & (events["event_id"] == 4))
            | (
                (events["log"] == "System")
                & events["event_id"].isin({7034, 7036, 7040, 7045})
            )
        )
    ]
    lines.extend(
        [
            "## Sysmon and service-state observations around S1",
            "",
            f"Showing Sysmon event 4 and System service-state/install rows (7034, 7036, 7040, 7045) from {window_start.isoformat()} to {window_end.isoformat()}.",
            "",
        ]
    )
    if relevant.empty:
        lines.append("No matching rows were present in this time range.")
    else:
        lines.extend(
            [
                "| Time (UTC) | Log | Event ID | Message |",
                "|---|---|---:|---|",
            ]
        )
        for _, row in relevant.iterrows():
            message = re.sub(r"\r\n?|\n", "<br>", str(row["message"]))
            message = message.replace("|", "\\|")
            lines.append(
                f"| {row['time'].isoformat()} | {row['log']} | "
                f"{row['event_id']} | {message} |"
            )

    service_rows = events.loc[
        events["time"].between(window_start, window_end)
        & events["message"].astype(str).str.contains(SERVICE_PATTERN, na=False)
    ]
    lines.extend(["", "Sysmon64 / Sysmon64b service-name evidence:"])
    if service_rows.empty:
        lines.append("- No Sysmon64 or Sysmon64b names were found in messages around S1.")
    else:
        for _, row in service_rows.iterrows():
            message = re.sub(r"\r\n?|\n", " ", str(row["message"]))
            lines.append(
                f"- {row['time'].isoformat()} ({row['log']} {row['event_id']}): "
                f"{message}"
            )
        service_names = set(
            name.casefold()
            for name in service_rows["message"].astype(str).str.findall(
                SERVICE_PATTERN
            ).explode().dropna()
        )
        if {"sysmon64", "sysmon64b"}.issubset(service_names):
            lines.append(
                "- The export shows a Sysmon64-to-Sysmon64b service-name change in this window; see the termination and installation/start rows above."
            )
        else:
            lines.append(
                "- The export does not show both Sysmon64 and Sysmon64b names in this window."
            )


def _driver_results(events, lines):
    with contextlib.redirect_stdout(io.StringIO()):
        matches = check_drivers(events)
    strong = [match for match in matches if match.get("strength") == "strong"]
    weak = [match for match in matches if match.get("strength") == "weak"]
    lines.extend(
        [
            "## Driver matches in the full file",
            "",
            f"- Strong matches: {len(strong)}",
            f"- Weak matches: {len(weak)}",
            "",
            "Every weak match path:",
        ]
    )
    if weak:
        for match in weak:
            lines.append(f"- {match.get('image_loaded', '')}")
    else:
        lines.append("- None.")
    return matches


def _unknown_events(events, lines):
    unknown = events.loc[
        ~events.apply(
            lambda row: int(row["event_id"])
            in KNOWN_EVENTS.get(str(row["log"]), set()),
            axis=1,
        )
    ]
    lines.extend(
        [
            "## Event IDs not listed in project instructions",
            "",
            "Top 10 by count:",
            "",
        ]
    )
    if unknown.empty:
        lines.append("- None.")
        return
    counts = unknown.groupby(["log", "event_id"], dropna=False).size()
    for (log_name, event_id), count in counts.sort_values(
        ascending=False, kind="stable"
    ).head(10).items():
        lines.append(f"- {log_name} event {event_id}: {count}")


def _train_and_test(events, lines):
    normal_end = S1_START
    cutoff = ACTIVITY_START + pd.Timedelta(minutes=10)
    normal = events.loc[
        (events["time"] >= ACTIVITY_START) & (events["time"] < normal_end)
    ].copy()
    remaining = normal.loc[normal["time"] >= cutoff].copy()
    if remaining.empty:
        raise ValueError(
            "No normal-period rows remain after the 10-minute cutoff."
        )
    observed_start = remaining["time"].min()
    observed_end = remaining["time"].max()
    split_time = observed_start + (observed_end - observed_start) * 0.7
    train_events = remaining.loc[remaining["time"] < split_time].copy()
    heldout_events = remaining.loc[remaining["time"] >= split_time].copy()
    excluded_rows = len(normal) - len(remaining)

    lines.extend(
        [
            "## Training split",
            "",
            f"- Normal period: {ACTIVITY_START.isoformat()} to {S1_START.isoformat()}.",
            f"- Excluded the first 10 minutes after activity_start as boot/install noise; cutoff: {cutoff.isoformat()}.",
            f"- Rows excluded by the cutoff: {excluded_rows}.",
            f"- Remaining observed normal data: {observed_start.isoformat()} to {observed_end.isoformat()}.",
            f"- First 70% split boundary by observed time: {split_time.isoformat()}.",
            f"- Training rows: {len(train_events)}; held-out normal rows: {len(heldout_events)}.",
            "",
        ]
    )
    train_features = build_features(train_events, window_minutes=1)
    model = train_model(train_features, contamination=0.01)
    return model, heldout_events


def main():
    lines = [
        "# Real VM evaluation",
        "",
        f"Input: `{INPUT_PATH.relative_to(ROOT)}`. Defaults: 1-minute windows, contamination 0.01, and correlator MIN_SILENCE_WINDOWS unchanged.",
        "",
    ]
    events = load_logs(INPUT_PATH)
    first_time = events["time"].min()
    last_time = events["time"].max()
    lines.extend(
        [
            "## File summary",
            "",
            f"- Total rows: {len(events)}",
            f"- Time range (UTC): {first_time.isoformat()} to {last_time.isoformat()}",
            "- Rows per log source:",
        ]
    )
    for source, count in events["log"].value_counts(dropna=False).items():
        lines.append(f"  - {source}: {count}")
    lines.append("")

    model, heldout_events = _train_and_test(events, lines)
    _write_normal_results(heldout_events, model, lines)
    lines.append("")

    s1_events, s1_features, s1_chains, s1_methods = _s1_results(
        events, model, lines
    )
    lines.append("")
    _event_observations(events, lines)
    lines.append("")
    full_matches = _driver_results(events, lines)
    lines.append("")
    _unknown_events(events, lines)

    html_path = ROOT / "reports" / "report_real_full.html"
    full_features = build_features(events, window_minutes=1)
    full_scored = score_windows(model, full_features)
    full_scored = baseline_b(full_scored)
    full_chains = find_chains(
        events,
        full_scored,
        full_matches,
        merge_periods(full_scored, "flag"),
        window_minutes=15,
    )
    make_report(
        INPUT_PATH.name,
        events,
        full_scored,
        full_chains,
        html_path,
    )
    lines.extend(
        [
            "",
            "## Report",
            "",
            f"Generated [`report_real_full.html`](report_real_full.html) with the event chart.",
        ]
    )

    report_text = "\n".join(lines) + "\n"
    output_path = ROOT / "reports" / "real_results.md"
    with output_path.open("w", encoding="utf-8", newline="\n") as output_file:
        output_file.write(report_text)
    print(report_text, end="")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
