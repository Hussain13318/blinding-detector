import sys
from pathlib import Path

import pandas as pd
from sklearn.ensemble import IsolationForest

from features import add_labels, build_features, feature_columns
from parser import load_logs


def train_model(train_features, contamination=0.01):
    """Fit Isolation Forest on normal training features."""
    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=42,
    )
    model.fit(train_features[feature_columns()])
    return model


def score_windows(model, features):
    """Add Isolation Forest decision scores and anomaly flags."""
    scored = features.copy()
    values = scored[feature_columns()]
    scored["score"] = model.decision_function(values)
    scored["flag"] = model.predict(values) == -1
    return scored


def baseline_b(features, minutes=10):
    """Flag each window in a continuous Sysmon silence period."""
    if minutes <= 0:
        raise ValueError("minutes must be greater than zero.")
    result = features.copy()
    flags = []
    active = False
    for _, row in result.iterrows():
        if row["sysmon"] > 0:
            active = False
        elif row["minutes_since_sysmon"] >= minutes:
            active = True
        flags.append(active)
    result["b_flag"] = flags
    return result


def merge_periods(features, flag_column):
    """Return start and exclusive end times for consecutive flagged windows."""
    if flag_column not in features.columns:
        raise KeyError(f"Missing flag column: {flag_column}")
    if features.empty:
        return []

    window_minutes = _window_minutes(features)
    periods = []
    start = None
    end = None
    for _, row in features.sort_values("window_start").iterrows():
        if bool(row[flag_column]):
            if start is None:
                start = row["window_start"]
            end = row["window_start"] + pd.Timedelta(minutes=window_minutes)
        elif start is not None:
            periods.append((start, end))
            start = None
            end = None
    if start is not None:
        periods.append((start, end))
    return periods


def _window_minutes(features):
    if len(features) < 2:
        return 1
    spacing = features["window_start"].sort_values().diff().dropna()
    if spacing.empty:
        return 1
    return max(1, int(spacing.min().total_seconds() // 60))


def _first_flag_time(features, column):
    flagged = features.loc[features[column]]
    return flagged["window_start"].iloc[0] if not flagged.empty else pd.NaT


def _delay_minutes(flag_time, start_time):
    if pd.isna(flag_time) or pd.isna(start_time) or not start_time:
        return None
    start = pd.to_datetime(start_time, utc=True)
    return (flag_time - start).total_seconds() / 60


def _load_label_map(path):
    labels = pd.read_csv(path, dtype=str).fillna("")
    return {row["file"]: row for _, row in labels.iterrows()}


def _evaluate():
    root = Path(__file__).resolve().parents[1]
    raw_dir = root / "data" / "raw"
    labels = _load_label_map(root / "data" / "labeled" / "labels.csv")
    output_rows = []
    test_files = [f"s{index}_{name}.csv" for index, name in enumerate(
        ["normal", "sysmon_stopped", "defender_off", "logs_cleared", "driver_chain"]
    )]

    for window_minutes in (1, 5):
        train_df = load_logs(raw_dir / "normal_train.csv")
        train_features = build_features(train_df, window_minutes)
        training_results = []
        for contamination in (0.01, 0.02, 0.05):
            model = train_model(train_features, contamination)
            train_scored = score_windows(model, train_features)
            train_flags = int(train_scored["flag"].sum())
            print(
                f"normal_train.csv, window={window_minutes}, "
                f"contamination={contamination:.2f}: {train_flags} flagged windows"
            )
            training_results.append(
                {
                    "file": "normal_train.csv",
                    "window_minutes": window_minutes,
                    "contamination": contamination,
                    "flagged_inside_tamper": 0,
                    "flagged_outside_tamper": train_flags,
                    "first_flag_time": _first_flag_time(train_scored, "flag"),
                    "delay_minutes": None,
                    "baseline_b_alerted": False,
                    "baseline_b_delay_minutes": None,
                    "training_flagged_windows": train_flags,
                }
            )

            for filename in test_files:
                test_df = load_logs(raw_dir / filename)
                features = build_features(test_df, window_minutes)
                label = labels[filename]
                labeled = add_labels(features, label, window_minutes)
                scored = score_windows(model, labeled)
                baseline = baseline_b(labeled)
                inside = int((scored["flag"] & scored["tamper"]).sum())
                outside = int((scored["flag"] & ~scored["tamper"]).sum())
                first_flag = _first_flag_time(scored, "flag")
                first_baseline = _first_flag_time(baseline, "b_flag")
                delay = _delay_minutes(first_flag, label["tamper_start"])
                baseline_delay = _delay_minutes(first_baseline, label["tamper_start"])
                baseline_alerted = not pd.isna(first_baseline)

                print(
                    f"{filename}, {window_minutes}, {contamination:.2f}, "
                    f"{inside}, {outside}, {first_flag}, {delay}, "
                    f"{'yes' if baseline_alerted else 'no'}, {baseline_delay}"
                )
                output_rows.append(
                    {
                        "file": filename,
                        "window_minutes": window_minutes,
                        "contamination": contamination,
                        "flagged_inside_tamper": inside,
                        "flagged_outside_tamper": outside,
                        "first_flag_time": first_flag,
                        "delay_minutes": delay,
                        "baseline_b_alerted": baseline_alerted,
                        "baseline_b_delay_minutes": baseline_delay,
                        "training_flagged_windows": None,
                    }
                )
        output_rows.extend(training_results)

    report_path = root / "reports" / "detector_results.csv"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(output_rows).to_csv(report_path, index=False)
    print(f"Saved results to {report_path.relative_to(root)}")


def _run_checks():
    root = Path(__file__).resolve().parents[1]
    raw_dir = root / "data" / "raw"
    labels = _load_label_map(root / "data" / "labeled" / "labels.csv")
    failures = []

    print("CHECK 1: window counts and missing values")
    files = ["normal_train.csv"] + [
        f"s{index}_{name}.csv" for index, name in enumerate(
            ["normal", "sysmon_stopped", "defender_off", "logs_cleared", "driver_chain"]
        )
    ]
    for filename in files:
        frame = load_logs(raw_dir / filename)
        features = build_features(frame, 1)
        expected = 4320 if filename == "normal_train.csv" else None
        count_ok = len(features) == expected if expected is not None else 175 <= len(features) <= 185
        no_nan = not features.isna().any().any()
        passed = count_ok and no_nan
        print(
            f"  {'PASS' if passed else 'FAIL'} {filename}: "
            f"{len(features)} windows, NaN={features.isna().sum().sum()}"
        )
        if not passed:
            failures.append(f"window count/NaN: {filename}")

    print("CHECK 2: source counts equal input rows")
    allowed = {"Sysmon", "System", "Security", "Defender", "CodeIntegrity"}
    for filename in files:
        frame = load_logs(raw_dir / filename)
        others = sorted(set(frame["log"].dropna()) - allowed)
        feature_table = build_features(frame, 1)
        count_sum = int(feature_table[feature_columns()[:5]].to_numpy().sum())
        passed = not others and count_sum == len(frame)
        print(
            f"  {'PASS' if passed else 'FAIL'} {filename}: "
            f"source counts={count_sum}, rows={len(frame)}, other logs={others}"
        )
        if not passed:
            failures.append(f"source count: {filename}")

    print("CHECK 3: anomaly flags inside tamper for S1, S3, S4")
    normal_features = build_features(load_logs(raw_dir / "normal_train.csv"), 1)
    model = train_model(normal_features, 0.01)
    for filename in ("s1_sysmon_stopped.csv", "s3_logs_cleared.csv", "s4_driver_chain.csv"):
        test = build_features(load_logs(raw_dir / filename), 1)
        labeled = add_labels(test, labels[filename], 1)
        scored = score_windows(model, labeled)
        inside = scored.loc[scored["tamper"] & scored["flag"]]
        delay = _delay_minutes(
            inside["window_start"].iloc[0] if not inside.empty else pd.NaT,
            labels[filename]["tamper_start"],
        )
        passed = not inside.empty
        print(
            f"  {'PASS' if passed else 'FAIL'} {filename}: "
            f"{len(inside)} flagged inside tamper, delay={delay}"
        )
        if not passed:
            failures.append(f"tamper flags: {filename}")

    s2 = build_features(load_logs(raw_dir / "s2_defender_off.csv"), 1)
    s2_labeled = add_labels(s2, labels["s2_defender_off.csv"], 1)
    s2_scored = score_windows(model, s2_labeled)
    s2_inside = int((s2_scored["flag"] & s2_scored["tamper"]).sum())
    print(
        f"CHECK 4: S2 detector behavior (informational, not a failure): "
        f"{s2_inside} flagged windows inside tamper"
    )

    s0 = build_features(load_logs(raw_dir / "s0_normal.csv"), 1)
    s0_labeled = add_labels(s0, labels["s0_normal.csv"], 1)
    s0_scored = score_windows(model, s0_labeled)
    s0_false = int((s0_scored["flag"] & ~s0_scored["tamper"]).sum())
    print(f"CHECK 5: S0 false-alarm windows: {s0_false}")

    s3_baseline = baseline_b(
        add_labels(
            build_features(load_logs(raw_dir / "s3_logs_cleared.csv"), 1),
            labels["s3_logs_cleared.csv"],
            1,
        )
    )
    s3_first_baseline = _first_flag_time(s3_baseline, "b_flag")
    s3_delay = _delay_minutes(
        s3_first_baseline, labels["s3_logs_cleared.csv"]["tamper_start"]
    )
    print(
        "CHECK 6: Baseline B on S3: "
        f"{'alerts' if not pd.isna(s3_first_baseline) else 'does not alert'}, "
        f"first alert={s3_first_baseline}, delay={s3_delay}"
    )

    if failures:
        print("FAILED CHECKS:")
        for failure in failures:
            print(f"  {failure}")
        return False
    print("ALL CHECKS PASSED")
    return True


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _evaluate()
    if not _run_checks():
        sys.exit(1)
