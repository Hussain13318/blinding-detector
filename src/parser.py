import re
from pathlib import Path

import pandas as pd


COLUMNS = [
    "time",
    "log",
    "event_id",
    "process",
    "image_loaded",
    "hashes",
    "message",
]
MESSAGE_FIELDS = {
    "process": re.compile(r"(?im)^\s*Image:\s*(.*?)\s*$"),
    "image_loaded": re.compile(r"(?im)^\s*ImageLoaded:\s*(.*?)\s*$"),
    "hashes": re.compile(r"(?im)^\s*Hashes:\s*(.*?)\s*$"),
}


def load_logs(path):
    """Load a clean CSV or a PowerShell Get-WinEvent CSV."""
    data = pd.read_csv(path, dtype={"log": "string"})
    required = {"time", "log", "event_id"}
    missing = required.difference(data.columns)
    if missing:
        raise ValueError(f"{path} is missing required columns: {sorted(missing)}")

    message_column = "message" if "message" in data.columns else "Message"
    messages = data[message_column].fillna("").astype(str) if message_column in data else pd.Series("", index=data.index)
    for column, pattern in MESSAGE_FIELDS.items():
        if column not in data.columns:
            data[column] = messages.map(
                lambda message: (match.group(1).strip() if (match := pattern.search(message)) else "")
            )
        else:
            data[column] = data[column].fillna("").astype(str)

    data["message"] = messages
    data["time"] = pd.to_datetime(data["time"], utc=True, errors="raise")
    data["event_id"] = pd.to_numeric(data["event_id"], errors="raise").astype(int)
    return data.reindex(columns=COLUMNS)


def load_many(list_of_paths):
    """Load multiple CSV files and sort the combined events by time."""
    frames = [load_logs(path) for path in list_of_paths]
    if not frames:
        return pd.DataFrame(
            {
                "time": pd.Series(dtype="datetime64[ns, UTC]"),
                "log": pd.Series(dtype="string"),
                "event_id": pd.Series(dtype="int64"),
                "process": pd.Series(dtype="object"),
                "image_loaded": pd.Series(dtype="object"),
                "hashes": pd.Series(dtype="object"),
                "message": pd.Series(dtype="object"),
            },
            columns=COLUMNS,
        )
    return pd.concat(frames, ignore_index=True).sort_values(
        "time", kind="mergesort", ignore_index=True
    )


def main():
    raw_dir = Path(__file__).resolve().parents[1] / "data" / "raw"
    for path in sorted(raw_dir.glob("*.csv")):
        events = load_logs(path)
        print(f"\n{path.name}: {len(events)} rows")
        counts = events.groupby(["log", "event_id"], dropna=False).size()
        for (log_name, event_id), count in counts.items():
            print(f"  {log_name}, {event_id}: {count}")


if __name__ == "__main__":
    main()
