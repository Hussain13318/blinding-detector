import pandas as pd


LOG_SOURCES = {
    "Sysmon": "sysmon",
    "System": "system",
    "Security": "security",
    "Defender": "defender",
    "CodeIntegrity": "codeintegrity",
}
FEATURE_COLUMNS = [
    "sysmon",
    "system",
    "security",
    "defender",
    "codeintegrity",
    "distinct_processes",
    "minutes_since_sysmon",
    "hour_of_day",
]


def build_features(df, window_minutes=1):
    """Build a continuous time-window feature table for one log file."""
    if window_minutes <= 0:
        raise ValueError("window_minutes must be greater than zero.")
    if df.empty:
        return pd.DataFrame(
            {
                "window_start": pd.Series(dtype="datetime64[ns, UTC]"),
                **{column: pd.Series(dtype="int64") for column in FEATURE_COLUMNS},
            }
        )

    events = df.copy()
    events["time"] = pd.to_datetime(events["time"], utc=True, errors="raise")
    first_window = events["time"].min().floor(f"{window_minutes}min")
    last_window = events["time"].max().floor(f"{window_minutes}min")
    window_starts = pd.date_range(
        first_window,
        last_window,
        freq=f"{window_minutes}min",
        tz="UTC",
    )
    features = pd.DataFrame({"window_start": window_starts})
    events["_window"] = events["time"].dt.floor(f"{window_minutes}min")

    for source, column in LOG_SOURCES.items():
        counts = events.loc[events["log"] == source].groupby("_window").size()
        features[column] = (
            features["window_start"].map(counts).fillna(0).astype("int64")
        )

    processes = events["process"].fillna("").astype(str).str.strip()
    process_events = events.loc[processes.ne("")].copy()
    process_events["_process"] = processes.loc[processes.ne("")]
    distinct = process_events.groupby("_window")["_process"].nunique()
    features["distinct_processes"] = (
        features["window_start"].map(distinct).fillna(0).astype("int64")
    )

    sysmon_times = events.loc[events["log"] == "Sysmon", "time"].sort_values()
    file_start = events["time"].min()
    window_ends = features["window_start"] + pd.Timedelta(minutes=window_minutes)
    elapsed_minutes = []
    for window_end in window_ends:
        previous = sysmon_times.loc[sysmon_times < window_end]
        last_sysmon = previous.iloc[-1] if not previous.empty else file_start
        elapsed_minutes.append((window_end - last_sysmon).total_seconds() / 60)
    features["minutes_since_sysmon"] = elapsed_minutes
    features["hour_of_day"] = features["window_start"].dt.hour
    return features[["window_start", *FEATURE_COLUMNS]]


def feature_columns():
    """Return the numeric feature columns used by the detector."""
    return FEATURE_COLUMNS.copy()


def add_labels(features, labels_row, window_minutes):
    """Mark windows that overlap the labeled tamper interval."""
    labeled = features.copy()
    labeled["tamper"] = False
    start_value = labels_row.get("tamper_start", "")
    end_value = labels_row.get("tamper_end", "")
    if pd.isna(start_value) or pd.isna(end_value) or not start_value or not end_value:
        return labeled

    tamper_start = pd.to_datetime(start_value, utc=True)
    tamper_end = pd.to_datetime(end_value, utc=True)
    window_ends = labeled["window_start"] + pd.Timedelta(minutes=window_minutes)
    labeled["tamper"] = (
        (labeled["window_start"] <= tamper_end)
        & (window_ends > tamper_start)
    )
    return labeled
