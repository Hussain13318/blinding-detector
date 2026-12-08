import contextlib
import io
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent))

from correlator import alerts, find_chains
from detector import baseline_b, merge_periods, score_windows, train_model
from drivers import check_drivers
from features import build_features
from parser import load_logs
from report import make_report


ROOT = Path(__file__).resolve().parents[1]
RAW_DIR = ROOT / "data" / "raw"
REPORTS_DIR = ROOT / "reports"
KNOWN_EVENTS = {
    "Sysmon": {1, 4, 6, 16},
    "System": {7045, 7036, 104},
    "Security": {1102},
    "Defender": {5001, 5010, 5012},
    "CodeIntegrity": set(),
}
SCENARIOS = {
    "S3": {
        "file": "vm_s3.csv",
        "start": pd.Timestamp("2026-12-07T17:58:35Z"),
        "end": pd.Timestamp("2026-12-07T17:58:35Z"),
    },
    "S5": {
        "file": "vm_s5.csv",
        "start": pd.Timestamp("2026-12-07T17:52:21Z"),
        "end": pd.Timestamp("2026-12-07T17:52:51Z"),
    },
    "S6": {
        "file": "vm_s6.csv",
        "start": pd.Timestamp("2026-12-08T19:45:05Z"),
        "end": pd.Timestamp("2026-12-08T19:52:09Z"),
    },
}
SPECIFIC_EVIDENCE = {
    "driver_service": "driver",
    "driver_load_strong": "driver",
    "driver_load_weak": "driver",
    "silence": "silence",
    "log_cleared": "log_cleared",
    "defender_disabled": "defender_event",
    "defender_changed": "defender_event",
    "sysmon_stopped": "sysmon_stopped",
}


def _interval(start, end):
    start = pd.to_datetime(start, utc=True)
    end = pd.to_datetime(end, utc=True)
    if end <= start:
        end = start + pd.Timedelta(minutes=1)
    return start, end


def _overlaps(first, second):
    first_start, first_end = _interval(*first)
    second_start, second_end = _interval(*second)
    return first_start < second_end and first_end > second_start


def _driver_matches(events):
    with contextlib.redirect_stdout(io.StringIO()):
        return check_drivers(events)


def _pipeline(events, model):
    features = build_features(events, window_minutes=1)
    features = score_windows(model, features)
    features = baseline_b(features)
    matches = _driver_matches(events)
    chains = find_chains(
        events,
        features,
        matches,
        merge_periods(features, "flag"),
        window_minutes=15,
    )
    return features, matches, chains


def _method_intervals(features, matches, chains):
    strong = [match for match in matches if match.get("strength") == "strong"]
    method_a = [
        _interval(match["time"], pd.to_datetime(match["time"], utc=True))
        for match in strong
    ]
    method_b = [_interval(start, end) for start, end in merge_periods(features, "b_flag")]
    method_c = [
        _interval(chain["start"], chain["end"]) for chain in alerts(chains)
    ]
    return {"A": method_a, "B": method_b, "C": method_c}


def _without_ai_chains(events, features, matches):
    features_without_ai = features.copy()
    features_without_ai["flag"] = False
    return find_chains(
        events,
        features_without_ai,
        matches,
        merge_periods(features_without_ai, "b_flag"),
        window_minutes=15,
    )


def _method_evidence(method, intervals, chains, target):
    matching = [
        item for item in intervals if _overlaps(item, target)
    ]
    if method == "A":
        return "driver" if matching else "none"
    if method == "B":
        return "silence" if matching else "none"

    chain_list = [
        chain
        for chain in alerts(chains)
        if _overlaps((chain["start"], chain["end"]), target)
    ]
    if not chain_list:
        return "none"
    categories = {
        SPECIFIC_EVIDENCE[item["type"]]
        for chain in chain_list
        for item in chain["evidence"]
        if item["type"] in SPECIFIC_EVIDENCE
    }
    return ", ".join(sorted(categories)) if categories else "other"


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
    lines.append("")


def _append_method_results(scenario, features, methods, chains, no_ai_chains, lines):
    start = scenario["start"]
    end = scenario["end"]
    target = _interval(start, end)
    all_methods = dict(methods)
    all_methods["C without AI"] = [
        _interval(chain["start"], chain["end"])
        for chain in alerts(no_ai_chains)
    ]
    chain_map = {"C": chains, "C without AI": no_ai_chains}
    lines.extend(
        [
            "## Methods",
            "",
            f"Selected rows: {len(features)}; analysis window {start - pd.Timedelta(minutes=30)} through {end + pd.Timedelta(minutes=30)} UTC.",
            "Detection means an alert interval overlaps the known scenario interval. If one overlaps, the first-alert time is the earliest overlapping alert; otherwise it is the earliest alert in the selected window.",
            "",
            "| Method | Detected | First alert time (UTC) | Delay from scenario start (minutes) | Evidence type |",
            "|---|---|---|---:|---|",
        ]
    )
    for method, intervals in all_methods.items():
        overlapping = [item for item in intervals if _overlaps(item, target)]
        first = min(overlapping or intervals, key=lambda item: item[0]) if intervals else None
        detected = bool(overlapping)
        delay = (
            (first[0] - start).total_seconds() / 60 if first is not None else None
        )
        delay_text = f"{delay:.2f}" if delay is not None else "n/a"
        evidence = _method_evidence(
            method, intervals, chain_map.get(method, []), target
        )
        lines.append(
            f"| {method} | {'yes' if detected else 'no'} | "
            f"{first[0].isoformat() if first is not None else 'n/a'} | "
            f"{delay_text} | {evidence} |"
        )
    lines.append("")
    return all_methods


def _append_chain_details(chains, lines, title="Correlator chains"):
    lines.extend([f"## {title}", ""])
    if not chains:
        lines.append("No chains were found.")
        lines.append("")
        return
    for chain in chains:
        evidence_types = ", ".join(item["type"] for item in chain["evidence"])
        lines.append(
            f"- `{chain['id']}` **{chain['level']}** ({chain['score']}/10), "
            f"{chain['start'].isoformat()} to {chain['end'].isoformat()}; "
            f"evidence: {evidence_types}"
        )
        for item in chain["evidence"]:
            lines.append(
                f"  - {item['time'].isoformat()} `{item['type']}`: {item['detail']}"
            )
    lines.append("")


def _append_s3_observations(events, chains, lines):
    start = SCENARIOS["S3"]["start"]
    near_start = start - pd.Timedelta(minutes=5)
    near_end = start + pd.Timedelta(minutes=5)
    after_end = start + pd.Timedelta(minutes=5)
    sysmon_after = events.loc[
        (events["log"] == "Sysmon")
        & (events["time"] >= start)
        & (events["time"] <= after_end)
    ]
    clear_rows = events.loc[
        (events["time"] >= near_start)
        & (events["time"] <= near_end)
        & (
            ((events["log"] == "System") & (events["event_id"] == 104))
            | ((events["log"] == "Security") & (events["event_id"] == 1102))
        )
    ]
    lines.extend(
        [
            "## S3 log-clear and Sysmon observations",
            "",
            f"Sysmon rows from the instant of the clear through {after_end.isoformat()}: {len(sysmon_after)}.",
            f"Sysmon kept logging right after the clear: {'yes' if not sysmon_after.empty else 'no rows observed in the next five minutes'}.",
            f"System 104 / Security 1102 rows within five minutes of the known clear time: {len(clear_rows)}.",
        ]
    )
    if clear_rows.empty:
        lines.append("- No System 104 or Security 1102 rows were found near the known time.")
    else:
        for _, row in clear_rows.iterrows():
            lines.append(
                f"- {row['time'].isoformat()} {row['log']} event {row['event_id']}: "
                f"{str(row['message']).replace(chr(10), ' ').replace(chr(13), ' ')}"
            )

    relevant_chains = [
        chain
        for chain in chains
        if any(item["type"] == "log_cleared" for item in chain["evidence"])
    ]
    lines.extend(["", "Correlator log_cleared evidence and risk level:"])
    if not relevant_chains:
        lines.append("- No chain contained log_cleared evidence.")
    else:
        for chain in relevant_chains:
            lines.append(
                f"- {chain['id']}: {chain['level']} ({chain['score']}/10)."
            )
            for item in chain["evidence"]:
                if item["type"] == "log_cleared":
                    lines.append(
                        f"  - {item['time'].isoformat()} {item['detail']}"
                    )
    lines.append("")


def _append_s5_result(events, scenario, all_methods, chains, no_ai_chains, lines):
    target = _interval(scenario["start"], scenario["end"])
    restart_rows = events.loc[
        events["time"].between(scenario["start"], scenario["end"], inclusive="both")
    ]
    near_start = scenario["start"] - pd.Timedelta(minutes=2)
    near_end = scenario["end"] + pd.Timedelta(minutes=2)
    nearby = events.loc[events["time"].between(near_start, near_end, inclusive="both")]
    service_rows = nearby.loc[
        (nearby["log"] == "System") & (nearby["event_id"] == 7036)
    ]
    flagged_methods = [
        name
        for name, intervals in all_methods.items()
        if any(_overlaps(interval, target) for interval in intervals)
    ]
    local_low_chains = [
        chain
        for chain in chains + no_ai_chains
        if chain["level"] == "LOW"
        and _overlaps((chain["start"], chain["end"]), target)
    ]
    passed = not flagged_methods
    lines.extend(
        [
            "## S5 benign service-restart check",
            "",
            f"Restart interval: {scenario['start'].isoformat()} to {scenario['end'].isoformat()} UTC.",
            f"Result: **{'PASS' if passed else 'FAIL'}** - "
            + (
                "no method raised an alert during the short restart."
                if passed
                else f"false alarm alert(s) occurred from: {', '.join(flagged_methods)}."
            ),
            f"Methods alerting in that interval: {', '.join(flagged_methods) if flagged_methods else 'none'}.",
            f"LOW-risk chains overlapping the restart (not MEDIUM+ alerts): {len(local_low_chains)}.",
            f"Rows inside the 30-second restart interval: {len(restart_rows)} "
            f"({', '.join(f'{source}={count}' for source, count in restart_rows['log'].value_counts().items()) or 'no events'}).",
            f"System 7036 service-state rows within two minutes of the restart: {len(service_rows)}.",
        ]
    )
    if service_rows.empty:
        lines.append(
            "The supplied export contains no nearby System 7036 row confirming the service stop/start."
        )
    else:
        for _, row in service_rows.iterrows():
            lines.append(
                f"- {row['time'].isoformat()}: {' '.join(str(row['message']).split())}"
            )
    for chain in local_low_chains:
        lines.append(
            f"- {chain['id']} LOW ({chain['score']}/10): "
            f"{[item['type'] for item in chain['evidence']]}"
        )
    lines.append("")


def _append_s6_observations(events, features, matches, chains, lines):
    start = SCENARIOS["S6"]["start"]
    end = SCENARIOS["S6"]["end"]
    during = events.loc[events["time"].between(start, end, inclusive="both")]
    per_source = during["log"].value_counts().to_dict()
    all_sources = list(KNOWN_EVENTS)
    complete_gap = during.empty
    gap_start = gap_end = None
    gap_seconds = 0.0
    if not during.empty:
        event_times = list(during["time"].sort_values())
        bounds = [start, *event_times, end]
        longest_gap = max(
            (
                (later - earlier, earlier, later)
                for earlier, later in zip(bounds, bounds[1:])
            ),
            key=lambda item: item[0],
        )
        gap_seconds = longest_gap[0].total_seconds()
        gap_start, gap_end = longest_gap[1], longest_gap[2]

    scenario_windows = features.loc[
        (features["window_start"] <= end)
        & (features["window_start"] + pd.Timedelta(minutes=1) > start)
    ]
    ai_flagged = scenario_windows.loc[scenario_windows["flag"]]
    ai_periods = merge_periods(features, "flag")
    overlapping_ai = [
        period for period in ai_periods if _overlaps(period, (start, end))
    ]
    relevant_chains = [
        chain
        for chain in chains
        if _overlaps((chain["start"], chain["end"]), (start, end))
    ]
    nearby_start = start - pd.Timedelta(minutes=15)
    nearby_end = end + pd.Timedelta(minutes=15)
    nearby = events.loc[events["time"].between(nearby_start, nearby_end)]
    relevant_rows = nearby.loc[
        (
            (nearby["log"] == "Sysmon")
            & (nearby["event_id"].isin({4, 6}))
        )
        | (
            (nearby["log"] == "System")
            & (nearby["event_id"].isin({7034, 7036, 7045, 104}))
        )
        | (
            (nearby["log"] == "Security")
            & (nearby["event_id"] == 1102)
        )
        | (
            (nearby["log"] == "Defender")
            & (nearby["event_id"].isin({5001, 5007, 5010, 5012}))
        )
    ]
    nearby_matches = [
        match
        for match in matches
        if nearby_start <= pd.to_datetime(match["time"], utc=True) <= nearby_end
    ]
    specific_types = sorted(
        {
            item["type"]
            for chain in chains
            for item in chain["evidence"]
            if item["type"] in {
                "driver_service",
                "driver_load_strong",
                "driver_load_weak",
                "defender_disabled",
                "defender_changed",
                "log_cleared",
                "sysmon_stopped",
            }
            and nearby_start <= item["time"] <= nearby_end
        }
    )
    silence_only = bool(relevant_chains) and not specific_types

    lines.extend(
        [
            "## S6 suspend-resume observation",
            "",
            f"Known suspended interval: {start.isoformat()} through {end.isoformat()} UTC.",
            f"Events from all sources inside the interval: {len(during)}.",
            f"Complete zero-event gap across all log sources: {'yes' if complete_gap else 'no'}.",
            (
                f"Longest all-source event-free gap inside it: "
                f"{gap_start.isoformat()} to {gap_end.isoformat()} "
                f"({gap_seconds:.2f} seconds)."
                if gap_start is not None
                else "No event-free-gap interval can be measured because no events were present."
            ),
            "Rows per source inside the interval:",
        ]
    )
    for source in all_sources:
        lines.append(f"- {source}: {int(per_source.get(source, 0))}")
    lines.extend(
        [
            f"AI-flagged windows overlapping the interval: {len(ai_flagged)}.",
            f"AI-flag periods overlapping the interval: {len(overlapping_ai)}.",
            f"Baseline B windows overlapping the interval: {int(scenario_windows['b_flag'].sum())}.",
        ]
    )
    if overlapping_ai:
        for period_start, period_end in overlapping_ai:
            lines.append(
                f"- AI-flag period: {period_start.isoformat()} to {period_end.isoformat()}."
            )
    if relevant_chains:
        lines.append(f"Correlator chains overlapping the interval: {len(relevant_chains)}.")
        for chain in relevant_chains:
            types = [item["type"] for item in chain["evidence"]]
            lines.append(
                f"- {chain['id']} {chain['level']} ({chain['score']}/10): {types}"
            )
            for item in chain["evidence"]:
                lines.append(
                    f"  - {item['time'].isoformat()} `{item['type']}`: {item['detail']}"
                )
    else:
        lines.append("Correlator chains overlapping the interval: none.")

    lines.append(
        "Specific driver/service/Defender/log-clear/Sysmon-stop evidence within 15 minutes: "
        + (", ".join(specific_types) if specific_types else "none.")
    )
    lines.append(f"Specific driver-load matches within 15 minutes: {len(nearby_matches)}.")
    if relevant_rows.empty:
        lines.append("No nearby Sysmon state/driver, System service/log-clear, Security log-clear, or Defender rows were found.")
    else:
        lines.append("Nearby potentially relevant event rows:")
        for _, row in relevant_rows.iterrows():
            message = " ".join(str(row["message"]).split())
            lines.append(
                f"- {row['time'].isoformat()} {row['log']} {row['event_id']}: "
                f"{message[:240]}"
            )
    if silence_only:
        lines.append(
            "Interpretation: **unexplained silence, no specific technique identified**."
        )
    elif relevant_chains and specific_types:
        lines.append("Interpretation: silence or alerts had specific evidence nearby; see the listed chain evidence.")
    elif not relevant_chains:
        if not overlapping_ai and not int(scenario_windows["b_flag"].sum()):
            lines.append("No AI or Baseline B silence alert overlapped the supplied interval.")
        elif overlapping_ai:
            lines.append(
                "The tool did not output 'unexplained silence, no specific technique identified': "
                "AI anomaly windows occurred, but the correlator emitted no chain."
            )
    lines.append("")


def _append_driver_results(events, lines):
    matches = _driver_matches(events)
    strong = [match for match in matches if match.get("strength") == "strong"]
    weak = [match for match in matches if match.get("strength") == "weak"]
    lines.extend(
        [
            "## Driver matches in full file",
            "",
            f"- Strong: {len(strong)}",
            f"- Weak: {len(weak)}",
            "",
        ]
    )
    for label, values in (("Strong", strong), ("Weak", weak)):
        lines.append(f"{label} match paths:")
        if not values:
            lines.append("- None.")
        for match in values:
            lines.append(
                f"- {match.get('image_loaded', '')}; SHA256={match.get('sha256', '') or 'none'}"
            )
        lines.append("")
    return matches


def _append_unknown_events(events, lines):
    unknown = events.loc[
        ~events.apply(
            lambda row: int(row["event_id"])
            in KNOWN_EVENTS.get(str(row["log"]), set()),
            axis=1,
        )
    ]
    lines.extend(["## Event IDs not listed in project instructions", "", "Top 10 by count:", ""])
    if unknown.empty:
        lines.append("- None.")
        return
    counts = unknown.groupby(["log", "event_id"], dropna=False).size()
    for (log_name, event_id), count in counts.sort_values(
        ascending=False, kind="stable"
    ).head(10).items():
        lines.append(f"- {log_name} event {event_id}: {count}")


def _evaluate_scenario(name, scenario, model, lines):
    path = RAW_DIR / scenario["file"]
    events = load_logs(path).sort_values("time", kind="mergesort", ignore_index=True)
    lines.extend(
        [
            f"# {name} evaluation",
            "",
            f"Input: `{path.relative_to(ROOT)}`. Defaults: 1-minute windows, contamination 0.01, and correlator MIN_SILENCE_WINDOWS unchanged.",
            "",
        ]
    )
    _append_file_summary(events, lines)

    start = scenario["start"]
    end = scenario["end"]
    lower = start - pd.Timedelta(minutes=30)
    upper = end + pd.Timedelta(minutes=30)
    window = events.loc[events["time"].between(lower, upper, inclusive="both")].copy()
    features, matches, chains = _pipeline(window, model)
    methods = _method_intervals(features, matches, chains)
    no_ai_chains = _without_ai_chains(window, features, matches)
    all_methods = _append_method_results(
        scenario, features, methods, chains, no_ai_chains, lines
    )
    _append_chain_details(chains, lines)

    if name == "S3":
        _append_s3_observations(events, chains, lines)
    elif name == "S5":
        _append_s5_result(
            events, scenario, all_methods, chains, no_ai_chains, lines
        )
    else:
        _append_s6_observations(events, features, matches, chains, lines)

    _append_driver_results(events, lines)
    _append_unknown_events(events, lines)

    report_path = REPORTS_DIR / f"report_real_{name.lower()}.html"
    make_report(path.name, window, features, chains, report_path)
    lines.extend(
        [
            "",
            "## HTML report",
            "",
            f"Generated [`{report_path.name}`]({report_path.name}) with an embedded event chart.",
            "",
        ]
    )
def main():
    train_events = load_logs(RAW_DIR / "normal_train.csv")
    train_features = build_features(train_events, window_minutes=1)
    model = train_model(train_features, contamination=0.01)

    lines = [
        "# Real VM evaluation: S3, S5, and S6",
        "",
        "All scenario analysis uses the main pipeline defaults: 1-minute windows, a model trained on `normal_train.csv`, contamination 0.01, and the unchanged correlator settings.",
        "",
        "Method detection means an alert overlaps the known scenario interval. For an instant event, the overlap interval is treated as one minute. If no alert overlaps, the first alert in the wider one-hour analysis window is shown, if present.",
        "",
    ]
    for name, scenario in SCENARIOS.items():
        _evaluate_scenario(name, scenario, model, lines)

    output = "\n".join(lines).rstrip() + "\n"
    output_path = REPORTS_DIR / "real_results_s3_s5_s6.md"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(output, encoding="utf-8", newline="\n")
    print(output, end="")


if __name__ == "__main__":
    main()
