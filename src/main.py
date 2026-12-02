import argparse
import contextlib
import io
import sys
from pathlib import Path

from correlator import alerts, find_chains
from detector import baseline_b, merge_periods, score_windows, train_model
from drivers import check_drivers
from features import build_features
from parser import load_logs
from report import make_report


LEVEL_RANK = {"LOW": 0, "MEDIUM": 1, "MEDIUM-HIGH": 2, "HIGH": 3}
ALL_SCENARIOS = [
    "s0_normal.csv",
    "s1_sysmon_stopped.csv",
    "s2_defender_off.csv",
    "s3_logs_cleared.csv",
    "s4_driver_chain.csv",
]


def _driver_matches(df):
    with contextlib.redirect_stdout(io.StringIO()):
        return check_drivers(df)


def _analyze(path, model, reports_dir):
    root = Path(__file__).resolve().parents[1]
    source = Path(path)
    if not source.is_absolute():
        source = (Path.cwd() / source).resolve()
    df = load_logs(source)
    features = build_features(df, window_minutes=1)
    scored = score_windows(model, features)
    scored = baseline_b(scored)
    ai_silence = merge_periods(scored, "flag")
    driver_matches = _driver_matches(df)
    chains = find_chains(
        df,
        scored,
        driver_matches,
        ai_silence,
        window_minutes=15,
    )
    report_path = reports_dir / f"report_{source.name}.html"
    make_report(source.name, df, scored, chains, report_path)
    return chains, scored, report_path


def main(argv=None):
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Detect security monitoring tampering.")
    parser.add_argument("file", nargs="?", help="CSV file to analyze")
    parser.add_argument("--all", action="store_true", help="Analyze S0 through S4")
    arguments = parser.parse_args(argv)
    if arguments.all and arguments.file:
        parser.error("Provide either a file or --all, not both.")
    if not arguments.all and not arguments.file:
        parser.error("Provide a CSV file or use --all.")

    train_df = load_logs(root / "data" / "raw" / "normal_train.csv")
    train_features = build_features(train_df, window_minutes=1)
    model = train_model(train_features, contamination=0.01)
    reports_dir = root / "reports"

    if arguments.all:
        print("file | chains | highest level | alert | Baseline B")
        for filename in ALL_SCENARIOS:
            chains, features, report_path = _analyze(
                root / "data" / "raw" / filename, model, reports_dir
            )
            highest = max(
                (chain["level"] for chain in chains),
                key=lambda level: LEVEL_RANK.get(level, -1),
                default="None",
            )
            baseline_alert = bool(features["b_flag"].any())
            print(
                f"{filename} | {len(chains)} | {highest} | "
                f"{'yes' if alerts(chains) else 'no'} | "
                f"{'yes' if baseline_alert else 'no'}"
            )
            print(f"  Report: {report_path}")
        return

    chains, features, report_path = _analyze(
        arguments.file, model, reports_dir
    )
    if chains:
        for chain in chains:
            print(
                f"{chain['id']}: {chain['level']} ({chain['score']}/10) "
                f"{chain['summary']}"
            )
    else:
        print("No tampering evidence found.")
    print(f"Alerts (MEDIUM or higher): {len(alerts(chains))}")
    print(f"Baseline B: {'yes' if features['b_flag'].any() else 'no'}")
    print(f"Report: {report_path}")


def _run_checks():
    root = Path(__file__).resolve().parents[1]
    raw_dir = root / "data" / "raw"
    reports_dir = root / "reports"
    train_df = load_logs(raw_dir / "normal_train.csv")
    model = train_model(build_features(train_df, 1), contamination=0.01)
    scenario_chains = {}

    for filename in ALL_SCENARIOS:
        chains, _, _ = _analyze(raw_dir / filename, model, reports_dir)
        scenario_chains[filename] = chains

    failures = []
    s0_alerts = alerts(scenario_chains["s0_normal.csv"])
    print(f"CHECK 1 s0 alert chains: {len(s0_alerts)}")
    if s0_alerts:
        print("  S0 chains with MEDIUM risk or higher:")
        for chain in s0_alerts:
            print(
                f"  {chain['id']} {chain['level']}: "
                f"{[item['type'] for item in chain['evidence']]}"
            )
        failures.append("S0 has medium-or-higher chains")
    else:
        print("  PASS: no medium-or-higher chains")

    s1_ok = any(
        chain["level"] == "HIGH"
        and {"sysmon_stopped", "silence"}.issubset(
            {item["type"] for item in chain["evidence"]}
        )
        for chain in scenario_chains["s1_sysmon_stopped.csv"]
    )
    print(f"CHECK 2 s1 HIGH with stopped+silence: {'PASS' if s1_ok else 'FAIL'}")
    if not s1_ok:
        failures.append("S1 missing HIGH stopped+silence chain")

    s2_ok = any(
        chain["level"] in ("MEDIUM", "MEDIUM-HIGH", "HIGH")
        and "defender_disabled"
        in {item["type"] for item in chain["evidence"]}
        for chain in scenario_chains["s2_defender_off.csv"]
    )
    print(f"CHECK 3 s2 defender-disabled chain: {'PASS' if s2_ok else 'FAIL'}")
    if not s2_ok:
        failures.append("S2 missing defender-disabled chain")

    s3_ok = any(
        chain["level"] == "HIGH"
        and {"log_cleared", "silence"}.issubset(
            {item["type"] for item in chain["evidence"]}
        )
        for chain in scenario_chains["s3_logs_cleared.csv"]
    )
    print(f"CHECK 4 s3 HIGH with log-cleared+silence: {'PASS' if s3_ok else 'FAIL'}")
    if not s3_ok:
        failures.append("S3 missing HIGH log-cleared+silence chain")

    s4_ok = any(
        chain["level"] == "HIGH"
        and {
            "driver_service",
            "driver_load_strong",
            "silence",
        }.issubset({item["type"] for item in chain["evidence"]})
        for chain in scenario_chains["s4_driver_chain.csv"]
    )
    print(f"CHECK 5 s4 HIGH service+strong+silence: {'PASS' if s4_ok else 'FAIL'}")
    if not s4_ok:
        failures.append("S4 missing HIGH service+strong+silence chain")

    missing_reports = []
    for filename in ALL_SCENARIOS:
        path = reports_dir / f"report_{filename}.html"
        if not path.is_file() or path.stat().st_size == 0:
            missing_reports.append(f"{filename}: missing or empty")
        elif "T1562.001" not in path.read_text(encoding="utf-8"):
            missing_reports.append(f"{filename}: missing T1562.001")
    print(
        f"CHECK 6 five HTML reports contain T1562.001: "
        f"{'PASS' if not missing_reports else 'FAIL'} "
        f"({5 - len(missing_reports)}/5)"
    )
    if missing_reports:
        for message in missing_reports:
            print(f"  {message}")
        failures.append("HTML reports")

    normal_features = build_features(train_df, 1)
    normal_scored = baseline_b(score_windows(model, normal_features))
    normal_matches = _driver_matches(train_df)
    normal_chains = find_chains(
        train_df,
        normal_scored,
        normal_matches,
        merge_periods(normal_scored, "flag"),
        window_minutes=15,
    )
    normal_alert_count = len(alerts(normal_chains))
    print(
        "CHECK 7 normal_train.csv medium-or-higher chains "
        f"(3 days): {normal_alert_count}"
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
    main()
