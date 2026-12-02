import contextlib
import csv
import hashlib
import io
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

import correlator
from correlator import alerts, find_chains
from detector import baseline_b, merge_periods, score_windows, train_model
from drivers import baseline_a, check_drivers
from features import build_features
from parser import load_logs


ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = [f"s{index}_{name}.csv" for index, name in enumerate(
    [
        "normal",
        "sysmon_stopped",
        "defender_off",
        "logs_cleared",
        "driver_chain",
        "maintenance",
    ]
)]
METHODS = ("A", "B", "C")
SETS = (
    ("seed42", ROOT / "data" / "raw", ROOT / "data" / "labeled" / "labels.csv"),
    ("rep43", ROOT / "data" / "raw" / "rep43", ROOT / "data" / "raw" / "rep43" / "labels.csv"),
    ("rep44", ROOT / "data" / "raw" / "rep44", ROOT / "data" / "raw" / "rep44" / "labels.csv"),
)
OLD_FILE_HASHES = {
    "normal_train.csv": "4666e687a827f12ce9c01939a99b2dbd33877d729e5639540eea4ae4c7edfe4d",
    "s0_normal.csv": "f31c3b53f905baf35d4bc81d2e8a33395f0ee037e9d22c87680ac87a9227e750",
    "s1_sysmon_stopped.csv": "dba278545819d081fc00cba8589e477a2bfbcfef29f052fab862891dc0d98493",
    "s2_defender_off.csv": "fa544bb066d5e1068eb835a28517889d1f0b5b4cca44d9c94d333575026970b3",
    "s3_logs_cleared.csv": "710f0ad1c3f7020a4d0e68f7928ab78588d369094da051bfdc27df6f6508e899",
    "s4_driver_chain.csv": "5f8ec04ef76f5a00a7a51ca96d9df88ae4c964c8fb316c00e85c07aaa335103e",
}

# Alert time is the start of the method's first alert.
# Detected means an alert overlaps [tamper_start, tamper_end + 15 minutes].
# Delay is the first alert time minus tamper_start, in minutes.
# For S0 and S5, any alert is a false alarm.
# Window truth overlaps tamper_start..tamper_end. A flags strong-driver
# windows, B flags b_flag windows, and C flags windows in MEDIUM+ chains.


def _read_labels(path):
    with path.open(encoding="utf-8", newline="") as file:
        return {row["file"]: row for row in csv.DictReader(file)}


def _driver_findings(df):
    with contextlib.redirect_stdout(io.StringIO()):
        return check_drivers(df), baseline_a(df)


def _pipeline(df, model, window_minutes=1):
    features = build_features(df, window_minutes=window_minutes)
    scored = score_windows(model, features)
    scored = baseline_b(scored)
    driver_matches, strong_matches = _driver_findings(df)
    ai_periods = merge_periods(scored, "flag")
    chains = find_chains(
        df,
        scored,
        driver_matches,
        ai_periods,
        window_minutes=15,
    )
    return scored, strong_matches, chains, driver_matches


def _truth_windows(features, labels, window_minutes):
    truth = pd.Series(False, index=features.index, dtype=bool)
    start_text = labels.get("tamper_start", "")
    end_text = labels.get("tamper_end", "")
    if not start_text or not end_text:
        return truth
    start = pd.to_datetime(start_text, utc=True)
    end = pd.to_datetime(end_text, utc=True)
    window_end = features["window_start"] + pd.Timedelta(minutes=window_minutes)
    return (features["window_start"] <= end) & (window_end > start)


def _window_mask(features, intervals, window_minutes):
    mask = pd.Series(False, index=features.index, dtype=bool)
    window_end = features["window_start"] + pd.Timedelta(minutes=window_minutes)
    for start, end in intervals:
        start = pd.to_datetime(start, utc=True)
        end = pd.to_datetime(end, utc=True)
        if end <= start:
            end = start + pd.Timedelta(minutes=window_minutes)
        mask |= (features["window_start"] < end) & (window_end > start)
    return mask


def _overlaps(start, end, lower, upper):
    start = pd.to_datetime(start, utc=True)
    end = pd.to_datetime(end, utc=True)
    lower = pd.to_datetime(lower, utc=True)
    upper = pd.to_datetime(upper, utc=True)
    if end <= start:
        end = start + pd.Timedelta(minutes=1)
    return start <= upper and end > lower


def _method_predictions(df, features, strong_matches, chains, window_minutes):
    starts = features["window_start"]
    a_windows = pd.Series(False, index=features.index, dtype=bool)
    a_alerts = []
    for match in strong_matches:
        when = pd.to_datetime(match["time"], utc=True)
        alert_start = when.floor(f"{window_minutes}min")
        a_alerts.append(
            (alert_start, alert_start + pd.Timedelta(minutes=window_minutes))
        )
        a_windows |= starts == alert_start

    b_periods = merge_periods(features, "b_flag")
    b_windows = features["b_flag"].astype(bool)
    b_alerts = list(b_periods)

    c_alert_chains = alerts(chains)
    c_alerts = [(chain["start"], chain["end"]) for chain in c_alert_chains]
    c_windows = _window_mask(features, c_alerts, window_minutes)
    return {
        "A": (a_windows, a_alerts),
        "B": (b_windows, b_alerts),
        "C": (c_windows, c_alerts),
    }


def _first_alert(alert_intervals):
    if not alert_intervals:
        return None
    return min(pd.to_datetime(start, utc=True) for start, _ in alert_intervals)


def _evaluate_scenario(set_name, filename, data_dir, labels, model):
    df = load_logs(data_dir / filename)
    features, strong_matches, chains, _ = _pipeline(df, model)
    label = labels[filename]
    truth = _truth_windows(features, label, 1)
    predictions = _method_predictions(
        df, features, strong_matches, chains, window_minutes=1
    )
    has_tamper = bool(label.get("tamper_start") and label.get("tamper_end"))
    lower = upper = None
    if has_tamper:
        lower = pd.to_datetime(label["tamper_start"], utc=True)
        upper = pd.to_datetime(label["tamper_end"], utc=True) + pd.Timedelta(minutes=15)

    rows = []
    for method in METHODS:
        predicted, intervals = predictions[method]
        first = _first_alert(intervals)
        detected = bool(
            has_tamper
            and any(_overlaps(start, end, lower, upper) for start, end in intervals)
        )
        delay = (
            (first - pd.to_datetime(label["tamper_start"], utc=True)).total_seconds()
            / 60
            if first is not None and has_tamper
            else None
        )
        rows.append(
            {
                "set": set_name,
                "scenario": label["scenario"],
                "method": method,
                "detected": detected,
                "delay_min": delay,
                "alerts_outside_tamper": int((predicted & ~truth).sum()),
            }
        )
    return {
        "df": df,
        "features": features,
        "truth": truth,
        "predictions": {method: predictions[method][0] for method in METHODS},
        "strong_matches": strong_matches,
        "chains": chains,
        "results": rows,
        "label": label,
    }


def _metrics(truth, predicted):
    truth = np.asarray(truth, dtype=bool)
    predicted = np.asarray(predicted, dtype=bool)
    tp = int(np.sum(truth & predicted))
    fp = int(np.sum(~truth & predicted))
    fn = int(np.sum(truth & ~predicted))
    predicted_positive = tp + fp
    actual_positive = tp + fn
    precision = tp / predicted_positive if predicted_positive else None
    recall = (
        tp / actual_positive
        if actual_positive and predicted_positive
        else None
    )
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision is not None and recall is not None and precision + recall
        else None
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "predicted_positive": predicted_positive,
    }


def _format_metric(value):
    return "n/a" if value is None else f"{value:.3f}"


def _format_delay(value):
    return "n/a" if value is None else f"{value:.1f}"


def _aggregate_metrics(results_by_set):
    aggregated = {}
    for set_name in results_by_set:
        for method in METHODS:
            truths = []
            predictions = []
            for record in results_by_set[set_name].values():
                truths.extend(record["truth"].tolist())
                predictions.extend(record["predictions"][method].tolist())
            aggregated[(set_name, method)] = _metrics(truths, predictions)

    averages = {}
    for method in METHODS:
        averages[method] = {}
        for metric in ("precision", "recall", "f1"):
            values = [
                aggregated[(set_name, method)][metric]
                for set_name, _, _ in SETS
                if aggregated[(set_name, method)][metric] is not None
            ]
            averages[method][metric] = (
                sum(values) / len(values) if values else None
            )
    return aggregated, averages


def _write_confusion_matrix(results_by_set):
    seed_results = results_by_set["seed42"]
    truth = np.concatenate(
        [record["truth"].to_numpy(dtype=bool) for record in seed_results.values()]
    )
    predicted = np.concatenate(
        [
            record["predictions"]["C"].to_numpy(dtype=bool)
            for record in seed_results.values()
        ]
    )
    matrix = np.array(
        [
            [np.sum(~truth & ~predicted), np.sum(~truth & predicted)],
            [np.sum(truth & ~predicted), np.sum(truth & predicted)],
        ],
        dtype=int,
    )
    figure, axis = plt.subplots(figsize=(5, 4))
    image = axis.imshow(matrix, cmap="Blues")
    axis.set_xticks([0, 1], labels=["No alert", "Alert"])
    axis.set_yticks([0, 1], labels=["Normal", "Tamper"])
    axis.set_xlabel("Predicted")
    axis.set_ylabel("Actual")
    axis.set_title("Method C window-level confusion matrix (seed 42)")
    for row in range(2):
        for column in range(2):
            axis.text(column, row, str(matrix[row, column]), ha="center", va="center")
    figure.colorbar(image, ax=axis, label="Windows")
    figure.tight_layout()
    figure.savefig(ROOT / "reports" / "confusion_matrix_C.png", dpi=140)
    plt.close(figure)
    return matrix


def _write_s1_chart(record):
    features = record["features"]
    chains = record["chains"]
    figure, axis = plt.subplots(figsize=(12, 4))
    event_sources = [
        column
        for column in ("sysmon", "system", "security", "defender", "codeintegrity")
        if column in features.columns
    ]
    axis.plot(
        features["window_start"],
        features[event_sources].sum(axis=1),
        color="#254b70",
        linewidth=1,
        label="Events per minute",
    )
    sysmon_stops = record["df"].loc[
        (record["df"]["log"] == "Sysmon")
        & (record["df"]["event_id"] == 4)
        & record["df"]["message"].str.contains("stopped", case=False, na=False)
    ]
    sysmon_starts = record["df"].loc[
        (record["df"]["log"] == "Sysmon")
        & (record["df"]["event_id"] == 4)
        & record["df"]["message"].str.contains("started", case=False, na=False)
    ]
    if not sysmon_stops.empty and not sysmon_starts.empty:
        axis.axvspan(
            sysmon_stops["time"].min(),
            sysmon_starts["time"].max(),
            color="red",
            alpha=0.18,
            label="Sysmon silent",
        )
    c_alerts = alerts(chains)
    if c_alerts:
        axis.axvline(
            min(chain["start"] for chain in c_alerts),
            color="#9b2226",
            linestyle="--",
            label="Method C alert start",
        )
    axis.set_title("S1 events per minute and Sysmon silence")
    axis.set_xlabel("Time (UTC)")
    axis.set_ylabel("Events")
    axis.legend()
    figure.autofmt_xdate()
    figure.tight_layout()
    figure.savefig(ROOT / "reports" / "chart_s1_alert.png", dpi=140)
    plt.close(figure)


def _write_summary(
    results_by_set, rows, aggregates, averages, confusion, ablation_rows
):
    summary_rows = []
    for filename in SCENARIOS:
        scenario = results_by_set["seed42"][filename]["label"]["scenario"]
        row = {"scenario": scenario}
        for method in METHODS:
            result = next(
                item
                for item in rows
                if item["set"] == "seed42"
                and item["scenario"] == scenario
                and item["method"] == method
            )
            row[method] = (
                f"{'yes' if result['detected'] else 'no'} / "
                f"{_format_delay(result['delay_min'])}"
            )
        summary_rows.append(row)

    lines = [
        "# Evaluation summary",
        "",
        "## Seed 42: detections and delay (minutes)",
        "",
        "| Scenario | Method A | Method B | Method C |",
        "|---|---:|---:|---:|",
    ]
    for row in summary_rows:
        lines.append(
            f"| {row['scenario']} | {row['A']} | {row['B']} | {row['C']} |"
        )

    lines.extend(
        [
            "",
            "## Detected counts across three sets",
            "",
            "| Scenario | Method A | Method B | Method C |",
            "|---|---:|---:|---:|",
        ]
    )
    for filename in SCENARIOS:
        scenario = results_by_set["seed42"][filename]["label"]["scenario"]
        cells = []
        for method in METHODS:
            count = sum(
                item["detected"]
                for item in rows
                if item["scenario"] == scenario and item["method"] == method
            )
            cells.append(f"{count}/3")
        lines.append(f"| {scenario} | {' | '.join(cells)} |")

    lines.extend(
        [
            "",
            "## Normal-training false alarms",
            "",
            "Counts are flagged windows over the 72-hour normal training file; rate is per 24 hours.",
            "",
            "| Method | False-alarm windows | Per 24 hours |",
            "|---|---:|---:|",
        ]
    )
    for method in METHODS:
        count = results_by_set["normal_train_false_alarms"][method]
        lines.append(f"| {method} | {count} | {count / 3:.3f} |")

    lines.extend(
        [
            "",
            "## Negative scenarios: false alarms",
            "",
            "S0 and S5 each contain about 3 hours of logs, which is a very small sample. Counts are false-alarm windows; rate is scaled to 24 hours.",
            "",
            "| Set | Scenario | Method | False-alarm windows | Per 24 hours |",
            "|---|---|---|---:|---:|",
        ]
    )
    for set_name, _, _ in SETS:
        for filename in ("s0_normal.csv", "s5_maintenance.csv"):
            record = results_by_set[set_name][filename]
            scenario = record["label"]["scenario"]
            for method in METHODS:
                count = int(
                    (
                        record["predictions"][method]
                        & ~record["truth"]
                    ).sum()
                )
                lines.append(
                    f"| {set_name} | {scenario} | {method} | {count} | {count * 8:.3f} |"
                )

    lines.extend(
        [
            "",
            "## Window-level metrics",
            "",
            "Average is the macro-average of defined per-set metrics; undefined metrics are excluded.",
            "",
            "| Set | Method | Precision | Recall | F1 | TP | FP | FN |",
            "|---|---|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for set_name, _, _ in SETS:
        for method in METHODS:
            metric = aggregates[(set_name, method)]
            lines.append(
                f"| {set_name} | {method} | "
                f"{_format_metric(metric['precision'])} | "
                f"{_format_metric(metric['recall'])} | "
                f"{_format_metric(metric['f1'])} | "
                f"{metric['tp']} | {metric['fp']} | {metric['fn']} |"
            )
    for method in METHODS:
        metric = averages[method]
        lines.append(
            f"| Average | {method} | {_format_metric(metric['precision'])} | "
            f"{_format_metric(metric['recall'])} | {_format_metric(metric['f1'])} | n/a | n/a | n/a |"
        )

    lines.extend(
        [
            "",
            "## Seed 42 Method C confusion matrix",
            "",
            "See `confusion_matrix_C.png` (rows: actual normal/tamper; columns: predicted no-alert/alert).",
            "",
            f"Counts: TN={confusion[0, 0]}, FP={confusion[0, 1]}, "
            f"FN={confusion[1, 0]}, TP={confusion[1, 1]}.",
            "",
            "## Missed expected detections",
            "",
        ]
    )
    misses = [
        f"- {item['set']} {item['scenario']} Method {item['method']}"
        for item in rows
        if results_by_set[item["set"]][
            next(
                filename
                for filename in SCENARIOS
                if results_by_set[item["set"]][filename]["label"]["scenario"]
                == item["scenario"]
            )
        ]["label"]["expect_alert"].lower() == "true"
        and not item["detected"]
    ]
    lines.extend(misses or ["- None."])

    lines.extend(["", "## False alarms outside tamper", ""])
    false_alarms = [
        f"- {item['set']} {item['scenario']} Method {item['method']}: "
        f"{item['alerts_outside_tamper']} flagged windows"
        for item in rows
        if item["alerts_outside_tamper"] > 0
    ]
    lines.extend(false_alarms or ["- None."])
    lines.extend(
        [
            "",
            "## Ablation false alarms",
            "",
            "AI-only means raw Isolation Forest flagged windows; MIN silence windows affects Method C only.",
            "",
        ]
    )
    ablation_false_alarms = [
        item
        for item in ablation_rows
        if item["s0_false_alarm_windows"]
        or item["s5_false_alarm_windows"]
        or item["normal_train_false_alarm_windows"]
    ]
    if ablation_false_alarms:
        lines.extend(
            [
                "| Window minutes | Contamination | MIN silence windows | Variant | S0 FP windows | S5 FP windows | Normal-train FP windows |",
                "|---:|---:|---:|---|---:|---:|---:|",
            ]
        )
        for item in ablation_false_alarms:
            lines.append(
                f"| {item['window_minutes']} | {item['contamination']:.2f} | "
                f"{item['min_silence_windows']} | {item['method']} | "
                f"{item['s0_false_alarm_windows']} | "
                f"{item['s5_false_alarm_windows']} | "
                f"{item['normal_train_false_alarm_windows']} |"
            )
    else:
        lines.append("- None.")

    output = "\n".join(lines) + "\n"
    (ROOT / "reports" / "eval_summary.md").write_text(output, encoding="utf-8")
    return output


def _run_ablation(seed42_labels):
    output_rows = []
    previous_minimum = correlator.MIN_SILENCE_WINDOWS
    try:
        for window_minutes in (1, 5):
            train_data = load_logs(ROOT / "data" / "raw" / "normal_train.csv")
            train_features = build_features(train_data, window_minutes)
            for contamination in (0.01, 0.02, 0.05):
                model = train_model(train_features, contamination=contamination)
                normal_scored = baseline_b(score_windows(model, train_features))
                normal_matches, _ = _driver_findings(train_data)
                for min_silence in (1, 3, 5):
                    correlator.MIN_SILENCE_WINDOWS = min_silence
                    detected_counts = {"C": 0, "AI-only": 0}
                    false_counts = {
                        method: {"s0": 0, "s5": 0}
                        for method in ("C", "AI-only")
                    }
                    for filename in SCENARIOS:
                        df = load_logs(ROOT / "data" / "raw" / filename)
                        features, _, chains, _ = _pipeline(
                            df,
                            model,
                            window_minutes=window_minutes,
                        )
                        label = seed42_labels[filename]
                        truth = _truth_windows(features, label, window_minutes)
                        if filename in ("s0_normal.csv", "s5_maintenance.csv"):
                            full_predictions = _method_predictions(
                                df,
                                features,
                                [],
                                chains,
                                window_minutes,
                            )["C"][0]
                            scenario_key = "s0" if filename == "s0_normal.csv" else "s5"
                            false_counts["C"][scenario_key] = int(
                                (full_predictions & ~truth).sum()
                            )
                            false_counts["AI-only"][scenario_key] = int(
                                (features["flag"].astype(bool) & ~truth).sum()
                            )
                        detected = bool(
                            label["expect_alert"].lower() == "true"
                            and any(
                                _overlaps(
                                    chain["start"],
                                    chain["end"],
                                    pd.to_datetime(label["tamper_start"], utc=True),
                                    pd.to_datetime(label["tamper_end"], utc=True)
                                    + pd.Timedelta(minutes=15),
                                )
                                for chain in alerts(chains)
                            )
                        )
                        if detected:
                            detected_counts["C"] += 1

                        ai_intervals = [
                            (
                                row["window_start"],
                                row["window_start"]
                                + pd.Timedelta(minutes=window_minutes),
                            )
                            for _, row in features.loc[features["flag"]].iterrows()
                        ]
                        ai_detected = bool(
                            label["expect_alert"].lower() == "true"
                            and any(
                                _overlaps(
                                    start,
                                    end,
                                    pd.to_datetime(label["tamper_start"], utc=True),
                                    pd.to_datetime(label["tamper_end"], utc=True)
                                    + pd.Timedelta(minutes=15),
                                )
                                for start, end in ai_intervals
                            )
                        )
                        if ai_detected:
                            detected_counts["AI-only"] += 1

                    normal_full_chains = find_chains(
                        train_data,
                        normal_scored,
                        normal_matches,
                        merge_periods(normal_scored, "flag"),
                        window_minutes=15,
                    )
                    normal_false = {
                        "C": int(
                            _method_predictions(
                                train_data,
                                normal_scored,
                                [],
                                normal_full_chains,
                                window_minutes,
                            )["C"][0].sum()
                        ),
                        "AI-only": int(
                            normal_scored["flag"].sum()
                        ),
                    }
                    for method in ("C", "AI-only"):
                        output_rows.append(
                            {
                                "window_minutes": window_minutes,
                                "contamination": contamination,
                                "min_silence_windows": min_silence,
                                "method": method,
                                "detected_expected_scenarios": detected_counts[method],
                                "expected_positive_scenarios": sum(
                                    row["expect_alert"].lower() == "true"
                                    for row in seed42_labels.values()
                                ),
                                "total_scenarios": 6,
                                "s0_false_alarm_windows": false_counts[method]["s0"],
                                "s5_false_alarm_windows": false_counts[method]["s5"],
                                "normal_train_false_alarm_windows": normal_false[method],
                            }
                        )
    finally:
        correlator.MIN_SILENCE_WINDOWS = previous_minimum

    pd.DataFrame(output_rows).to_csv(
        ROOT / "reports" / "ablation.csv", index=False
    )
    return output_rows


def _print_checks(rows, labels_by_set, results_by_set, metrics, ablation_rows):
    print("CHECK 1: original CSV SHA256 values match the recorded baseline:")
    hash_failures = []
    for filename, expected in OLD_FILE_HASHES.items():
        actual = hashlib.sha256(
            (ROOT / "data" / "raw" / filename).read_bytes()
        ).hexdigest()
        passed = actual == expected
        print(f"  {'PASS' if passed else 'FAIL'} {filename}: {actual}")
        if not passed:
            hash_failures.append(filename)
    print("CHECK 2: s5_maintenance.csv exists; labels.csv rows per set:")
    label_failures = []
    for set_name, data_dir, labels_path in SETS:
        labels = labels_by_set[set_name]
        s5_label = labels.get("s5_maintenance.csv", {})
        passed = (
            (data_dir / "s5_maintenance.csv").is_file()
            and len(labels) == 6
            and s5_label.get("expect_alert", "").lower() == "false"
            and not s5_label.get("tamper_start")
            and not s5_label.get("tamper_end")
        )
        print(
            f"  {'PASS' if passed else 'FAIL'} {set_name}: "
            f"s5={(data_dir / 's5_maintenance.csv').is_file()}, labels={len(labels)}"
        )
        if not passed:
            label_failures.append(set_name)

    print("CHECK 3: undefined metrics:")
    metric_failure = False
    for (set_name, method), metric in metrics.items():
        if metric["predicted_positive"] == 0:
            safe = (
                metric["precision"] is None
                and metric["recall"] is None
                and metric["f1"] is None
            )
            print(
                f"  {'PASS' if safe else 'FAIL'} {set_name} Method {method}: predicted positives=0; "
                f"precision={_format_metric(metric['precision'])}, "
                f"recall={_format_metric(metric['recall'])}, "
                f"F1={_format_metric(metric['f1'])}"
            )
            metric_failure = metric_failure or not safe
    if not any(metric["predicted_positive"] == 0 for metric in metrics.values()):
        print("  PASS: all printed metrics have predicted positives.")

    print("CHECK 4: missed expected scenarios:")
    misses = [
        (item["set"], item["scenario"], item["method"])
        for item in rows
        if labels_by_set[item["set"]][
            next(
                filename
                for filename in SCENARIOS
                if results_by_set[item["set"]][filename]["label"]["scenario"]
                == item["scenario"]
            )
        ]["expect_alert"].lower() == "true"
        and not item["detected"]
    ]
    for item in misses or ["None"]:
        print(f"  {item}")

    print("False alarms (flagged windows outside tamper; includes negative scenarios):")
    false_alarms = [
        (item["set"], item["scenario"], item["method"], item["alerts_outside_tamper"])
        for item in rows
        if item["alerts_outside_tamper"] > 0
    ]
    for item in false_alarms or ["None"]:
        print(f"  {item}")
    print("S0/S5 false alarm windows:")
    for item in rows:
        if item["scenario"] in ("S0", "S5"):
            print(
                f"  {item['set']} {item['scenario']} Method {item['method']}: "
                f"{item['alerts_outside_tamper']}"
            )
    print("Ablation false alarms on S0, S5, and normal_train:")
    ablation_false_alarms = [
        (
            item["window_minutes"],
            item["contamination"],
            item["min_silence_windows"],
            item["method"],
            item["s0_false_alarm_windows"],
            item["s5_false_alarm_windows"],
            item["normal_train_false_alarm_windows"],
        )
        for item in ablation_rows
        if item["s0_false_alarm_windows"]
        or item["s5_false_alarm_windows"]
        or item["normal_train_false_alarm_windows"]
    ]
    for item in ablation_false_alarms or ["None"]:
        if item == "None":
            print("  None")
        else:
            (
                window_minutes,
                contamination,
                min_silence,
                method,
                s0_count,
                s5_count,
                normal_count,
            ) = item
            print(
                f"  window={window_minutes}, contamination={contamination}, "
                f"MIN={min_silence}, {method}: S0={s0_count}, "
                f"S5={s5_count}, normal_train={normal_count}"
            )
    if hash_failures or label_failures or metric_failure:
        print("FAILED CHECKS:")
        for filename in hash_failures:
            print(f"  original CSV changed: {filename}")
        for set_name in label_failures:
            print(f"  S5 or labels check failed: {set_name}")
        if metric_failure:
            print("  a metric without predicted positives was not marked n/a")
        return False
    print("CHECKS 1-3: PASS")
    return True


def main():
    reports = ROOT / "reports"
    reports.mkdir(parents=True, exist_ok=True)
    train_data = load_logs(ROOT / "data" / "raw" / "normal_train.csv")
    model = train_model(build_features(train_data, 1), contamination=0.01)

    results_by_set = {}
    labels_by_set = {}
    result_rows = []
    for set_name, data_dir, labels_path in SETS:
        labels = _read_labels(labels_path)
        labels_by_set[set_name] = labels
        results_by_set[set_name] = {}
        for filename in SCENARIOS:
            record = _evaluate_scenario(
                set_name, filename, data_dir, labels, model
            )
            results_by_set[set_name][filename] = record
            result_rows.extend(record["results"])

    pd.DataFrame(result_rows).to_csv(
        reports / "eval_results.csv", index=False
    )
    metrics, averages = _aggregate_metrics(results_by_set)
    confusion = _write_confusion_matrix(results_by_set)
    _write_s1_chart(results_by_set["seed42"]["s1_sysmon_stopped.csv"])

    seed42_labels = labels_by_set["seed42"]
    ablation_rows = _run_ablation(seed42_labels)
    normal_features, normal_strong, normal_chains, _ = _pipeline(
        train_data, model
    )
    normal_predictions = _method_predictions(
        train_data, normal_features, normal_strong, normal_chains, 1
    )
    normal_false_alarms = {
        method: int(normal_predictions[method][0].sum())
        for method in METHODS
    }
    results_by_set["normal_train_false_alarms"] = normal_false_alarms
    summary = _write_summary(
        results_by_set,
        result_rows,
        metrics,
        averages,
        confusion,
        ablation_rows,
    )
    checks_passed = _print_checks(
        result_rows,
        labels_by_set,
        results_by_set,
        metrics,
        ablation_rows,
    )

    print("Ablation: method C and AI-only; window sizes 1 and 5 are supported.")
    print(f"  Rows written: {len(ablation_rows)}")
    print("Evaluation summary (short version):")
    for line in summary.splitlines():
        if line.startswith("| S") or line.startswith("| Average"):
            print(line)
    print(f"Saved reports under {reports}")
    if not checks_passed:
        raise SystemExit(1)


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    main()
