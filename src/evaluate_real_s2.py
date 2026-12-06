import contextlib
import io
import re
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

from correlator import alerts
from detector import baseline_b, merge_periods, score_windows, train_model
from drivers import check_drivers
from evaluate_real import (
    KNOWN_EVENTS,
    ROOT,
    _feature_pipeline,
    _interval,
    _method_alerts,
    _overlap,
)
from features import build_features
from parser import load_logs
from report import make_report


INPUT_PATH = ROOT / "data" / "raw" / "vm_s2.csv"
S2_START = pd.Timestamp("2026-12-06T17:31:29Z")
S2_END = pd.Timestamp("2026-12-06T17:36:30Z")
DEFENDER_IDS = {5001, 5007, 5010, 5012}


def _time_window(events):
    start = S2_START - pd.Timedelta(minutes=30)
    end = S2_END + pd.Timedelta(minutes=30)
    window = events.loc[events["time"].between(start, end)].copy()
    return start, end, window


def _first_interval(intervals):
    return min(intervals, key=lambda value: value[0]) if intervals else None


def _overlap_trigger(method, intervals, chains):
    overlapping = [
        interval
        for interval in intervals
        if _overlap(
            interval[0],
            interval[1],
            S2_START,
            S2_END + pd.Timedelta(minutes=1),
        )
    ]
    if not overlapping:
        return "none"
    if method == "A":
        return "driver"
    if method == "B":
        return "silence"
    evidence_types = set()
    for chain in alerts(chains):
        if _overlap(
            chain["start"],
            chain["end"],
            S2_START,
            S2_END + pd.Timedelta(minutes=1),
        ):
            evidence_types.update(item["type"] for item in chain["evidence"])
    labels = []
    if any(item.startswith("driver_load") for item in evidence_types):
        labels.append("driver")
    if "silence" in evidence_types:
        labels.append("silence")
    if evidence_types.intersection(
        {"defender_disabled", "defender_changed"}
    ):
        labels.append("Defender event")
    if not labels:
        labels.append("other")
    return ", ".join(labels)


def _append_file_summary(events, lines):
    lines.extend(
        [
            "## File summary",
            "",
            f"- Total rows: {len(events)}",
            f"- Time range (UTC): {events['time'].min().isoformat()} to {events['time'].max().isoformat()}",
            "- Rows per log source:",
        ]
    )
    for source, count in events["log"].value_counts(dropna=False).items():
        lines.append(f"  - {source}: {count}")


def _append_method_results(window, features, driver_matches, chains, lines):
    methods = _method_alerts(
        window,
        features,
        driver_matches,
        chains,
    )
    lines.extend(
        [
            "## S2 methods",
            "",
            f"Test rows: {len(window)} from {S2_START - pd.Timedelta(minutes=30)} through {S2_END + pd.Timedelta(minutes=30)}.",
            "When an alert overlaps S2, the reported first alert is the earliest such alert; otherwise it is the earliest alert in the wider analysis window.",
            "",
            "| Method | Detected | First alert time (UTC) | Delay from s2_start (minutes) | Evidence for alert overlapping S2 |",
            "|---|---|---|---:|---|",
        ]
    )
    s2_interval = _interval(S2_START, S2_END + pd.Timedelta(minutes=1))
    for method in ("A", "B", "C"):
        intervals = methods[method]
        overlapping = [
            interval
            for interval in intervals
            if _overlap(interval[0], interval[1], s2_interval[0], s2_interval[1])
        ]
        detected = bool(overlapping)
        first = _first_interval(overlapping or intervals)
        delay = (
            (first[0] - S2_START).total_seconds() / 60
            if first is not None
            else None
        )
        delay_text = f"{delay:.2f}" if delay is not None else "n/a"
        trigger = _overlap_trigger(method, intervals, chains)
        lines.append(
            f"| {method} | {'yes' if detected else 'no'} | "
            f"{first[0].isoformat() if first is not None else 'n/a'} | "
            f"{delay_text} | {trigger} |"
        )
    return methods


def _append_detector_observation(window, features, lines):
    in_s2 = features.loc[
        (features["window_start"] <= S2_END)
        & (
            features["window_start"] + pd.Timedelta(minutes=1)
            > S2_START
        )
    ]
    flagged = in_s2.loc[in_s2["flag"]]
    ai_periods = merge_periods(features, "flag")
    ai_overlaps = [
        period
        for period in ai_periods
        if _overlap(period[0], period[1], S2_START, S2_END)
    ]
    pre_s2_ai_periods = [
        period
        for period in ai_periods
        if period[1] <= S2_START
    ]
    lines.extend(
        [
            "## AI and silence observation",
            "",
            f"- Isolation Forest flagged windows overlapping the S2 interval: {len(flagged)}.",
            f"- AI-flag periods overlapping the S2 interval: {len(ai_overlaps)}.",
            f"- AI-flag periods earlier in the selected analysis window: {len(pre_s2_ai_periods)}.",
            f"- Baseline B windows overlapping the S2 interval: {int(in_s2['b_flag'].sum())}.",
            "",
            "No AI or silence flags were observed in the interval."
            if flagged.empty and not ai_overlaps
            else "AI or silence flags occurred in this interval; the observed flags are reported above.",
        ]
    )
    if not flagged.empty:
        for _, row in flagged.iterrows():
            lines.append(
                f"- AI flag at {row['window_start'].isoformat()}; "
                f"Sysmon events={int(row['sysmon'])}, "
                f"minutes_since_sysmon={row['minutes_since_sysmon']:.2f}."
            )
    if ai_overlaps:
        for start, end in ai_overlaps:
            lines.append(f"- AI flag period: {start.isoformat()} to {end.isoformat()}.")
    if pre_s2_ai_periods:
        for start, end in pre_s2_ai_periods:
            lines.append(
                f"- Earlier AI flag period outside S2: {start.isoformat()} to {end.isoformat()}."
            )


def _append_defender_chains(chains, lines):
    s2_chains = [
        chain
        for chain in alerts(chains)
        if any(
            item["type"] in ("defender_disabled", "defender_changed")
            and _overlap(item["time"], item["time"] + pd.Timedelta(minutes=1), S2_START, S2_END)
            for item in chain["evidence"]
        )
    ]
    lines.extend(
        [
            "## Correlator alert from Defender event",
            "",
        ]
    )
    if not s2_chains:
        lines.append("No MEDIUM-or-higher chain in the S2 interval was triggered by a Defender event.")
        return []

    for chain in s2_chains:
        types = {item["type"] for item in chain["evidence"]}
        has_silence = "silence" in types
        lines.extend(
            [
                f"Chain `{chain['id']}`: **{chain['level']}**, score {chain['score']}/10.",
                f"- Alert from Defender event without silence: {'yes' if not has_silence else 'no'}.",
                "- Evidence:",
            ]
        )
        for item in chain["evidence"]:
            lines.append(
                f"  - {item['time'].isoformat()} `{item['type']}`: {item['detail']}"
            )
        lines.append("")
    return s2_chains


def _driver_matches(events):
    with contextlib.redirect_stdout(io.StringIO()):
        return check_drivers(events)


def _append_driver_results(events, lines):
    matches = _driver_matches(events)
    strong = [match for match in matches if match.get("strength") == "strong"]
    weak = [match for match in matches if match.get("strength") == "weak"]
    lines.extend(
        [
            "## Driver matches",
            "",
            f"- Strong: {len(strong)}",
            f"- Weak: {len(weak)}",
            "- Every weak match path:",
        ]
    )
    lines.extend(
        [f"  - {match.get('image_loaded', '')}" for match in weak]
        or ["  - None."]
    )


def _append_event_rows(window, lines):
    relevant = window.loc[
        (window["log"] == "Defender")
        & window["event_id"].isin(DEFENDER_IDS)
    ]
    lines.extend(
        [
            "## Defender rows near S2",
            "",
            "| Time (UTC) | Event ID | Message |",
            "|---|---:|---|",
        ]
    )
    if relevant.empty:
        lines.append("| None | | No Defender 5001, 5007, 5010, or 5012 rows in the selected window. |")
        return
    for _, row in relevant.iterrows():
        message = re.sub(r"\r\n?|\n", "<br>", str(row["message"]))
        message = message.replace("|", "\\|")
        lines.append(
            f"| {row['time'].isoformat()} | {row['event_id']} | {message} |"
        )


def _append_unknown_events(events, lines):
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


def main():
    lines = [
        "# Real VM evaluation - S2 Defender",
        "",
        f"Input: `{INPUT_PATH.relative_to(ROOT)}`. Defaults: 1-minute windows, contamination 0.01, and correlator MIN_SILENCE_WINDOWS unchanged.",
        "",
    ]
    events = load_logs(INPUT_PATH)
    _append_file_summary(events, lines)
    lines.append("")

    train_data = load_logs(ROOT / "data" / "raw" / "normal_train.csv")
    train_features = build_features(train_data, window_minutes=1)
    model = train_model(train_features, contamination=0.01)

    window_start, window_end, window = _time_window(events)
    features, driver_matches, chains = _feature_pipeline(window, model)
    _append_method_results(window, features, driver_matches, chains, lines)
    lines.append("")
    _append_detector_observation(window, features, lines)
    lines.append("")
    s2_defender_chains = _append_defender_chains(chains, lines)
    _append_event_rows(window, lines)
    lines.append("")
    _append_driver_results(events, lines)
    lines.append("")
    _append_unknown_events(events, lines)

    html_path = ROOT / "reports" / "report_real_s2.html"
    report_features = features.loc[
        (features["window_start"] <= S2_END)
        & (
            features["window_start"] + pd.Timedelta(minutes=1)
            > S2_START
        )
    ]
    make_report(
        INPUT_PATH.name,
        window,
        report_features,
        s2_defender_chains,
        html_path,
    )
    lines.extend(
        [
            "",
            "## HTML report",
            "",
            "[`report_real_s2.html`](report_real_s2.html) charts the supplied S2 interval only. It renders without a silent-period span while Sysmon continues logging.",
            "",
            f"Selected S2 window: {window_start.isoformat()} to {window_end.isoformat()}.",
        ]
    )
    output = "\n".join(lines) + "\n"
    output_path = ROOT / "reports" / "real_results_s2.md"
    with output_path.open("w", encoding="utf-8", newline="\n") as report_file:
        report_file.write(output)
    print(output, end="")


if __name__ == "__main__":
    main()
