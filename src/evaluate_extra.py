import sys
from pathlib import Path

import pandas as pd

from correlator import alerts, find_chains
from detector import merge_periods, train_model
from evaluate import (
    ROOT,
    SCENARIOS,
    SETS,
    _first_alert,
    _method_predictions,
    _overlaps,
    _pipeline,
    _read_labels,
    _truth_windows,
    _window_mask,
)
from features import build_features
from parser import load_logs


def _result_row(features, truth, predicted, intervals, labels):
    start_text = labels.get("tamper_start", "")
    end_text = labels.get("tamper_end", "")
    has_tamper = bool(start_text and end_text)
    first = _first_alert(intervals)
    detected = False
    delay = None
    if has_tamper:
        start = pd.to_datetime(start_text, utc=True)
        end = pd.to_datetime(end_text, utc=True) + pd.Timedelta(minutes=15)
        detected = any(
            _overlaps(alert_start, alert_end, start, end)
            for alert_start, alert_end in intervals
        )
        if first is not None:
            delay = (first - start).total_seconds() / 60
    return {
        "detected": detected,
        "delay": delay,
        "false_alarm_windows": int((predicted & ~truth).sum()),
    }


def _scenario_data(data_dir, labels, filename, model):
    df = load_logs(data_dir / filename)
    features, strong_matches, full_chains, driver_matches = _pipeline(df, model)
    label = labels[filename]
    truth = _truth_windows(features, label, 1)

    full_predicted, full_intervals = _method_predictions(
        df, features, strong_matches, full_chains, 1
    )["C"]
    full = _result_row(
        features, truth, full_predicted, full_intervals, label
    )

    baseline_periods = merge_periods(features, "b_flag")
    without_ai_chains = find_chains(
        df,
        features,
        driver_matches,
        baseline_periods,
        window_minutes=15,
    )
    without_ai_intervals = [
        (chain["start"], chain["end"]) for chain in alerts(without_ai_chains)
    ]
    without_ai_predicted = _window_mask(features, without_ai_intervals, 1)
    without_ai = _result_row(
        features,
        truth,
        without_ai_predicted,
        without_ai_intervals,
        label,
    )
    return {
        "features": features,
        "truth": truth,
        "full_predicted": full_predicted,
        "full": full,
        "without_ai_predicted": without_ai_predicted,
        "without_ai": without_ai,
    }


def _format_delay(value):
    return "n/a" if value is None else f"{value:.1f}"


def _part_one(data_dir, labels, model):
    lines = [
        "## Part 1 - Method C window breakdown (seed 42)",
        "",
        "| Scenario | Tamper windows | TP | FN | FP |",
        "|---|---:|---:|---:|---:|",
    ]
    fn_windows = {}
    for filename in SCENARIOS:
        record = _scenario_data(data_dir, labels, filename, model)
        truth = record["truth"]
        predicted = record["full_predicted"]
        tp = int((truth & predicted).sum())
        fn = int((truth & ~predicted).sum())
        fp = int((~truth & predicted).sum())
        scenario = labels[filename]["scenario"]
        lines.append(
            f"| {scenario} | {int(truth.sum())} | {tp} | {fn} | {fp} |"
        )
        if fn:
            starts = record["features"].loc[
                truth & ~predicted, "window_start"
            ]
            fn_windows[scenario] = [value.isoformat() for value in starts]

    lines.extend(["", "### False-negative window starts", ""])
    if fn_windows:
        for scenario, starts in fn_windows.items():
            lines.append(f"**{scenario}:**")
            lines.append("")
            lines.extend(f"- {start}" for start in starts)
            lines.append("")
    else:
        lines.append("None.")
    return lines


def _part_two(set_data):
    lines = [
        "## Part 2 - Method C with and without AI",
        "",
        "C without AI builds correlator silence periods from Baseline B (`b_flag`) rather than Isolation Forest flags. All other pipeline steps are unchanged.",
        "",
        "| Set | Scenario | C full detected | Delay min | False-alarm windows | C without AI detected | Delay min | False-alarm windows |",
        "|---|---|---|---:|---:|---|---:|---:|",
    ]
    for set_name, _, _ in SETS:
        for filename in SCENARIOS:
            record = set_data[set_name][filename]
            scenario = record["label"]["scenario"]
            full = record["full"]
            without_ai = record["without_ai"]
            lines.append(
                f"| {set_name} | {scenario} | "
                f"{'yes' if full['detected'] else 'no'} | "
                f"{_format_delay(full['delay'])} | "
                f"{full['false_alarm_windows']} | "
                f"{'yes' if without_ai['detected'] else 'no'} | "
                f"{_format_delay(without_ai['delay'])} | "
                f"{without_ai['false_alarm_windows']} |"
            )

    lines.extend(
        [
            "",
            "### normal_train.csv false-alarm windows",
            "",
            "| Variant | False-alarm windows |",
            "|---|---:|",
        ]
    )
    normal = set_data["seed42"]["normal_train.csv"]
    lines.append(f"| C full | {normal['full']['false_alarm_windows']} |")
    lines.append(
        f"| C without AI | {normal['without_ai']['false_alarm_windows']} |"
    )
    return lines


def main():
    train_data = load_logs(ROOT / "data" / "raw" / "normal_train.csv")
    model = train_model(build_features(train_data, 1), contamination=0.01)

    data_dirs = {set_name: data_dir for set_name, data_dir, _ in SETS}
    label_paths = {set_name: label_path for set_name, _, label_path in SETS}
    labels = {
        set_name: _read_labels(label_paths[set_name])
        for set_name in data_dirs
    }

    set_data = {}
    for set_name, data_dir in data_dirs.items():
        set_data[set_name] = {}
        for filename in SCENARIOS:
            set_data[set_name][filename] = _scenario_data(
                data_dir, labels[set_name], filename, model
            )
            set_data[set_name][filename]["label"] = labels[set_name][filename]

    normal_df = train_data
    normal_features, strong_matches, full_chains, driver_matches = _pipeline(
        normal_df, model
    )
    no_ai_chains = find_chains(
        normal_df,
        normal_features,
        driver_matches,
        merge_periods(normal_features, "b_flag"),
        window_minutes=15,
    )
    normal_truth = pd.Series(False, index=normal_features.index, dtype=bool)
    full_prediction = _method_predictions(
        normal_df, normal_features, strong_matches, full_chains, 1
    )["C"][0]
    no_ai_intervals = [
        (chain["start"], chain["end"]) for chain in alerts(no_ai_chains)
    ]
    no_ai_prediction = _window_mask(normal_features, no_ai_intervals, 1)
    set_data["seed42"]["normal_train.csv"] = {
        "full": {
            "false_alarm_windows": int((full_prediction & ~normal_truth).sum())
        },
        "without_ai": {
            "false_alarm_windows": int((no_ai_prediction & ~normal_truth).sum())
        },
    }

    lines = [
        "# Extra evaluation",
        "",
        "Model: trained once on normal_train.csv with 1-minute windows and contamination 0.01.",
        "",
    ]
    lines.extend(_part_one(data_dirs["seed42"], labels["seed42"], model))
    lines.append("")
    lines.extend(_part_two(set_data))
    output = "\n".join(lines) + "\n"
    report_path = ROOT / "reports" / "eval_extra.md"
    report_path.write_text(output, encoding="utf-8")
    print(output, end="")


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
