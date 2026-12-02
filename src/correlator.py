import re

import pandas as pd

from detector import baseline_b, merge_periods


MIN_SILENCE_WINDOWS = 3
POINTS = {
    "driver_load_strong": 3,
    "driver_service": 1,
    "silence": 2,
    "sysmon_stopped": 2,
    "log_cleared": 2,
    "defender_disabled": 2,
    "driver_load_weak": 1,
}
# Points per evidence type: strong driver 3, service 1, silence 2,
# Sysmon stopped 2, log cleared 2, Defender disabled 2, weak driver 1.
RISK_ORDER = ["LOW", "MEDIUM", "MEDIUM-HIGH", "HIGH"]
SERVICE_NAME_PATTERN = re.compile(
    r"(?im)^\s*(?:Service Name|ServiceName)\s*:\s*(.*?)\s*$"
)
SERVICE_PATH_PATTERN = re.compile(
    r"(?im)^\s*(?:Service File Name|Image Path|ImagePath|Path)\s*:\s*(.*?)\s*$"
)
WINDOW_PATH_PATTERN = re.compile(r"(?i)\b[A-Z]:\\[^\r\n\"]+")


def _time(value):
    return pd.to_datetime(value, utc=True)


def _window_minutes(features):
    if len(features) < 2:
        return 1
    differences = features["window_start"].sort_values().diff().dropna()
    if differences.empty:
        return 1
    return max(1, int(differences.min().total_seconds() // 60))


def _evidence(when, evidence_type, detail, **extra):
    return {
        "time": _time(when),
        "type": evidence_type,
        "detail": detail,
        **extra,
    }


def _service_detail(row):
    message = str(row.get("message", "") or "")
    name_match = SERVICE_NAME_PATTERN.search(message)
    path_match = SERVICE_PATH_PATTERN.search(message)
    name = str(row.get("process", "") or "").strip()
    path = str(row.get("image_loaded", "") or "").strip()
    if name_match:
        name = name_match.group(1).strip()
    if path_match:
        path = path_match.group(1).strip()
    if not path:
        path_match = WINDOW_PATH_PATTERN.search(message)
        if path_match:
            path = path_match.group(0).strip()
    return f"Service name: {name or 'unknown'}; path: {path or 'unknown'}"


def _quiet_ai_periods(features, periods, window_minutes):
    quiet_periods = []
    for start, end in periods:
        start = _time(start)
        end = _time(end)
        selected = features.loc[
            (features["window_start"] >= start)
            & (features["window_start"] < end)
        ].sort_values("window_start")
        if selected.empty:
            continue

        run = []
        for _, row in selected.iterrows():
            quiet = row["sysmon"] == 0
            if quiet:
                run.append(row)
            else:
                _append_quiet_run(quiet_periods, run, window_minutes)
                run = []
        _append_quiet_run(quiet_periods, run, window_minutes)
    return quiet_periods


def _append_quiet_run(periods, rows, window_minutes):
    if len(rows) < MIN_SILENCE_WINDOWS:
        return
    values = [float(row["minutes_since_sysmon"]) for row in rows]
    if values[-1] <= values[0] or any(
        later < earlier for earlier, later in zip(values, values[1:])
    ):
        return
    start = rows[0]["window_start"]
    end = rows[-1]["window_start"] + pd.Timedelta(minutes=window_minutes)
    periods.append((start, end, "AI"))


def _merge_silence_sources(periods):
    if not periods:
        return []
    ordered = sorted(periods, key=lambda period: period[0])
    combined = []
    for start, end, source in ordered:
        if combined and start <= combined[-1]["end"]:
            combined[-1]["end"] = max(combined[-1]["end"], end)
            combined[-1]["sources"].add(source)
        else:
            combined.append(
                {"start": start, "end": end, "sources": {source}}
            )
    return combined


def _collect_silence(features, silence_periods, window_minutes):
    ai_periods = (
        merge_periods(features, "flag")
        if silence_periods is None and "flag" in features.columns
        else (silence_periods or [])
    )
    accepted = _quiet_ai_periods(features, ai_periods, window_minutes)

    baseline_features = features
    if "b_flag" not in baseline_features.columns:
        baseline_features = baseline_b(baseline_features)
    for start, end in merge_periods(baseline_features, "b_flag"):
        accepted.append((_time(start), _time(end), "Baseline B"))

    return _merge_silence_sources(accepted)


def _collect_event_evidence(df, driver_matches):
    evidence = []
    for _, row in df.iterrows():
        event_id = int(row["event_id"])
        log_name = str(row["log"])
        message = str(row.get("message", "") or "")

        if log_name == "System" and event_id == 7045:
            evidence.append(
                _evidence(
                    row["time"], "driver_service", _service_detail(row)
                )
            )
        elif (
            log_name == "Sysmon"
            and event_id == 4
            and "stopped" in message.casefold()
        ):
            evidence.append(
                _evidence(
                    row["time"],
                    "sysmon_stopped",
                    message or "Sysmon state changed to stopped",
                )
            )
        elif log_name == "System" and event_id == 7036:
            lowered = message.casefold()
            if "sysmon" in lowered and "stopped" in lowered:
                evidence.append(
                    _evidence(
                        row["time"],
                        "sysmon_stopped",
                        message or "Sysmon service stopped",
                    )
                )
        elif (log_name == "System" and event_id == 104) or (
            log_name == "Security" and event_id == 1102
        ):
            evidence.append(
                _evidence(
                    row["time"],
                    "log_cleared",
                    message or f"{log_name} log cleared (event {event_id})",
                )
            )
        elif log_name == "Defender" and event_id == 5001:
            evidence.append(
                _evidence(
                    row["time"],
                    "defender_disabled",
                    message or "Defender real-time protection disabled",
                )
            )
        elif log_name == "Defender" and event_id in (5010, 5012):
            evidence.append(
                _evidence(
                    row["time"],
                    "defender_changed",
                    message or f"Defender configuration changed (event {event_id})",
                )
            )

    for match in driver_matches:
        strength = match.get("strength")
        if strength not in ("strong", "weak"):
            continue
        evidence_type = (
            "driver_load_strong" if strength == "strong" else "driver_load_weak"
        )
        image = str(match.get("image_loaded", "") or "")
        digest = str(match.get("sha256", "") or "")
        detail = f"Loaded {image or 'unknown path'}"
        if digest:
            detail += f"; SHA256={digest}"
        clues = match.get("clues") or []
        if clues:
            detail += "; " + "; ".join(clues)
        evidence.append(
            _evidence(match["time"], evidence_type, detail)
        )
    return evidence


def _risk_level(types):
    has = types.__contains__
    if has("driver_service") and has("driver_load_strong") and (
        has("silence") or has("sysmon_stopped")
    ):
        return "HIGH"
    if has("log_cleared") and has("silence"):
        return "HIGH"
    if has("sysmon_stopped") and has("silence"):
        return "HIGH"
    if has("defender_disabled") and has("silence"):
        return "HIGH"
    if has("driver_load_strong"):
        return "MEDIUM-HIGH"
    if has("log_cleared"):
        return "MEDIUM-HIGH"
    if has("defender_disabled"):
        return "MEDIUM"
    if has("silence"):
        return "MEDIUM"
    if has("driver_load_weak") and types.issubset({"driver_load_weak"}):
        return "LOW"
    return "LOW"


def _summary(level, types):
    if level == "HIGH" and "driver_service" in types:
        return "A driver service installation, vulnerable driver load, and monitoring disruption occurred close together."
    if level == "HIGH" and "log_cleared" in types:
        return "A security log was cleared near a period of monitoring silence."
    if level == "HIGH" and "sysmon_stopped" in types:
        return "Sysmon was stopped during a period of monitoring silence."
    if level == "HIGH" and "defender_disabled" in types:
        return "Defender protection was disabled during a period of monitoring silence."
    if level == "MEDIUM-HIGH" and "driver_load_strong" in types:
        return "A loaded driver matched a known vulnerable-driver hash."
    if level == "MEDIUM-HIGH":
        return "A Windows security log-clearing event was observed."
    if level == "MEDIUM":
        return "Defender real-time protection was disabled."
    if level == "LOW":
        if "driver_load_weak" in types:
            return "A driver filename matched a known sample and may be a false alarm."
        return "A monitoring configuration change was observed."
    return "Monitoring silence was observed."


def _make_chain(chain_id, evidence):
    evidence = sorted(evidence, key=lambda item: item["time"])
    types = {item["type"] for item in evidence}
    level = _risk_level(types)
    score = min(10, sum(POINTS.get(item_type, 0) for item_type in types))
    start = evidence[0]["time"]
    end = max(
        item.get("period_end", item["time"])
        for item in evidence
    )
    return {
        "id": chain_id,
        "start": start,
        "end": end,
        "level": level,
        "score": score,
        "technique": "T1562.001",
        "evidence": evidence,
        "summary": _summary(level, types),
    }


def find_chains(
    df,
    features,
    driver_matches,
    silence_periods,
    window_minutes=15,
):
    """Correlate monitoring-tampering evidence into time-bounded chains."""
    if window_minutes <= 0:
        raise ValueError("window_minutes must be greater than zero.")
    feature_window = _window_minutes(features)
    evidence = _collect_event_evidence(df, driver_matches)
    for period in _collect_silence(features, silence_periods, feature_window):
        start = period["start"]
        end = period["end"]
        sources = " and ".join(sorted(period["sources"]))
        evidence.append(
            _evidence(
                start,
                "silence",
                f"{sources} monitoring silence from {start.isoformat()} to {end.isoformat()}",
                period_start=start,
                period_end=end,
            )
        )

    evidence.sort(key=lambda item: item["time"])
    groups = []
    current = []
    last_time = None
    for item in evidence:
        item_time = _time(item["time"])
        if (
            current
            and (item_time - last_time).total_seconds() > window_minutes * 60
        ):
            groups.append(current)
            current = []
        current.append(item)
        last_time = item_time
    if current:
        groups.append(current)

    return [
        _make_chain(f"chain-{index:03d}", group)
        for index, group in enumerate(groups, start=1)
    ]


def alerts(chains):
    """Return alert chains at MEDIUM risk or higher."""
    rank = {level: index for index, level in enumerate(RISK_ORDER)}
    return [
        chain
        for chain in chains
        if rank.get(chain["level"], -1) >= rank["MEDIUM"]
    ]
