import csv
import argparse
import json
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests


ROOT = Path(__file__).resolve().parents[1]
DRIVERS_FILE = ROOT / "data" / "loldrivers" / "drivers.json"
OUTPUT_COLUMNS = [
    "time",
    "log",
    "event_id",
    "process",
    "image_loaded",
    "hashes",
    "message",
]
NORMAL_PROCESSES = [
    "notepad.exe",
    "cmd.exe",
    "ping.exe",
    "nslookup.exe",
    "chrome.exe",
    "explorer.exe",
    "svchost.exe",
]
BAD_HASH_PATTERN = re.compile(r"[0-9a-fA-F]{64}\Z")


def format_time(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def make_row(when, log, event_id, process="", image_loaded="", hashes="", message=""):
    return {
        "time": format_time(when),
        "log": log,
        "event_id": str(event_id),
        "process": process,
        "image_loaded": image_loaded,
        "hashes": hashes,
        "message": message,
    }


def ensure_drivers_file():
    if DRIVERS_FILE.exists():
        return

    DRIVERS_FILE.parent.mkdir(parents=True, exist_ok=True)
    last_error = None
    for attempt in range(2):
        try:
            response = requests.get(
                "https://www.loldrivers.io/api/drivers.json", timeout=60
            )
            response.raise_for_status()
            DRIVERS_FILE.write_bytes(response.content)
            return
        except requests.RequestException as error:
            last_error = error

    raise RuntimeError(
        f"LOLDrivers download failed after two attempts: {last_error}"
    ) from last_error


def load_driver_hashes():
    ensure_drivers_file()
    with DRIVERS_FILE.open(encoding="utf-8-sig") as file:
        records = json.load(file)
    if not isinstance(records, list):
        raise ValueError("LOLDrivers JSON must contain a list of driver records.")

    hashes = set()
    first_valid_hash = None
    for record in records:
        if not isinstance(record, dict):
            continue
        samples = record.get("KnownVulnerableSamples", [])
        if not isinstance(samples, list):
            continue
        for sample in samples:
            if not isinstance(sample, dict):
                continue
            value = sample.get("SHA256")
            if isinstance(value, str) and BAD_HASH_PATTERN.fullmatch(value):
                hashes.add(value.lower())
                if first_valid_hash is None:
                    first_valid_hash = value

    if first_valid_hash is None:
        raise ValueError("LOLDrivers contains no valid 64-character SHA256 sample.")
    return hashes, f"SHA256={first_valid_hash}"


def fake_hash(rng, known_hashes):
    while True:
        value = "".join(rng.choice("0123456789abcdef") for _ in range(64))
        if value not in known_hashes:
            return f"SHA256={value}"


def add_process_events(rows, start, end, rng, known_hashes, silence_ranges=()):
    current = start
    while current < end:
        silence_end = next(
            (gap_end for gap_start, gap_end in silence_ranges
             if gap_start <= current < gap_end),
            None,
        )
        if silence_end is not None:
            current = silence_end
            continue

        process = rng.choice(NORMAL_PROCESSES)
        rows.append(
            make_row(current, "Sysmon", 1, process=process, message="Process created")
        )
        delay = rng.randint(10, 20) if 9 <= current.hour < 18 else rng.randint(40, 90)
        next_time = current + timedelta(seconds=delay)
        crossed_gap = next(
            (
                gap_end
                for gap_start, gap_end in silence_ranges
                if current < gap_start and next_time >= gap_start
            ),
            None,
        )
        current = crossed_gap if crossed_gap is not None else next_time


def add_normal_driver_event(rows, when, rng, known_hashes):
    driver_name = f"sampleflt_{rng.randint(100, 9999)}.sys"
    path = f"C:\\Windows\\System32\\drivers\\{driver_name}"
    rows.append(
        make_row(
            when,
            "Sysmon",
            6,
            process="System",
            image_loaded=path,
            hashes=fake_hash(rng, known_hashes),
            message="Driver loaded",
        )
    )


def add_periodic_events(rows, start, end, rng):
    current = start + timedelta(minutes=rng.randint(2, 5))
    while current < end:
        rows.append(
            make_row(current, "Security", 4624, message="Successful logon")
        )
        current += timedelta(minutes=rng.randint(2, 5))

    current = start + timedelta(minutes=30)
    while current < end:
        rows.append(
            make_row(
                current,
                "System",
                7036,
                message="Normal service state change",
            )
        )
        current += timedelta(minutes=30)


def add_normal_activity(rows, start, end, rng, known_hashes, silence_ranges=()):
    add_process_events(rows, start, end, rng, known_hashes, silence_ranges)
    add_periodic_events(rows, start, end, rng)

    if end - start >= timedelta(days=1):
        day_count = (end.date() - start.date()).days + 1
        for day_offset in range(day_count):
            day = start.date() + timedelta(days=day_offset)
            for _ in range(3):
                hour = rng.randint(0, 23)
                minute = rng.randint(0, 59)
                when = datetime(
                    day.year, day.month, day.day, hour, minute,
                    rng.randint(0, 59), tzinfo=timezone.utc
                )
                if start <= when < end:
                    add_normal_driver_event(rows, when, rng, known_hashes)
    else:
        for minute in (20, 150):
            when = start + timedelta(minutes=minute)
            if when < end and not any(
                gap_start <= when < gap_end for gap_start, gap_end in silence_ranges
            ):
                add_normal_driver_event(rows, when, rng, known_hashes)


def write_rows(path, rows):
    rows.sort(key=lambda row: row["time"])
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=OUTPUT_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    return len(rows)


def generate_normal_train(rng, known_hashes):
    start = datetime(2026, 11, 2, tzinfo=timezone.utc)
    end = start + timedelta(days=3)
    rows = []
    add_normal_activity(rows, start, end, rng, known_hashes)
    return ROOT / "data" / "raw" / "normal_train.csv", rows


def generate_maintenance_scenario(rng, known_hashes, out_dir):
    start = datetime(2026, 11, 10, 12, tzinfo=timezone.utc)
    end = start + timedelta(hours=3)
    reboot = start + timedelta(minutes=90)
    reboot_end = reboot + timedelta(minutes=4)
    rows = []
    add_normal_activity(
        rows,
        start,
        end,
        rng,
        known_hashes,
        silence_ranges=[(reboot, reboot_end)],
    )
    rows = [
        row
        for row in rows
        if not (
            format_time(reboot)
            <= row["time"]
            <= format_time(reboot_end)
        )
    ]

    spooler_stop = start + timedelta(hours=1)
    rows.extend(
        [
            make_row(
                spooler_stop,
                "System",
                7036,
                message="Print Spooler service entered the stopped state",
            ),
            make_row(
                spooler_stop + timedelta(seconds=20),
                "System",
                7036,
                message="Print Spooler service entered the running state",
            ),
            make_row(
                reboot,
                "System",
                7036,
                message="Sysmon service entered the stopped state",
            ),
            make_row(
                reboot_end,
                "Sysmon",
                4,
                message="Sysmon started",
            ),
        ]
    )
    return out_dir / "s5_maintenance.csv", rows


def generate_test_scenarios(rng, known_hashes, real_bad_hash, out_dir):
    start = datetime(2026, 11, 10, 12, tzinfo=timezone.utc)
    end = start + timedelta(hours=3)
    attack = start + timedelta(hours=1)
    gap_ends = {
        "s1_sysmon_stopped.csv": attack + timedelta(minutes=30),
        "s3_logs_cleared.csv": attack + timedelta(minutes=10),
        "s4_driver_chain.csv": attack + timedelta(minutes=21),
    }
    scenarios = [
        ("s0_normal.csv", "S0", None),
        ("s1_sysmon_stopped.csv", "S1", (attack, gap_ends["s1_sysmon_stopped.csv"])),
        ("s2_defender_off.csv", "S2", None),
        ("s3_logs_cleared.csv", "S3", (attack, gap_ends["s3_logs_cleared.csv"])),
        (
            "s4_driver_chain.csv",
            "S4",
            (attack + timedelta(minutes=1), gap_ends["s4_driver_chain.csv"]),
        ),
    ]

    outputs = []
    labels = []
    for filename, scenario, silence in scenarios:
        rows = []
        silence_ranges = [silence] if silence is not None else []
        add_normal_activity(rows, start, end, rng, known_hashes, silence_ranges)

        if scenario == "S1":
            rows.extend(
                [
                    make_row(attack, "Sysmon", 4, message="Sysmon stopped"),
                    make_row(
                        attack,
                        "System",
                        7036,
                        message="Sysmon service stopped",
                    ),
                    make_row(
                        gap_ends[filename],
                        "Sysmon",
                        4,
                        message="Sysmon started",
                    ),
                    make_row(
                        gap_ends[filename],
                        "System",
                        7036,
                        message="Sysmon service started",
                    ),
                ]
            )
        elif scenario == "S2":
            rows.append(
                make_row(
                    attack,
                    "Defender",
                    5001,
                    message="Real-time protection disabled",
                )
            )
        elif scenario == "S3":
            rows.extend(
                [
                    make_row(attack, "Security", 1102, message="Audit log cleared"),
                    make_row(attack, "System", 104, message="Event log cleared"),
                ]
            )
        elif scenario == "S4":
            driver_path = r"C:\ProgramData\OEM\Firmware\drv.sys"
            driver_load = attack + timedelta(minutes=1)
            rows.extend(
                [
                    make_row(
                        attack,
                        "System",
                        7045,
                        process="VulnDrvSvc",
                        image_loaded=driver_path,
                        message="Driver service installed",
                    ),
                    make_row(
                        driver_load,
                        "Sysmon",
                        6,
                        process="System",
                        image_loaded=driver_path,
                        hashes=real_bad_hash,
                        message="Driver loaded",
                    ),
                ]
            )

        outputs.append((out_dir / filename, rows))
        if silence is None and scenario == "S0":
            labels.append(
                {
                    "file": filename,
                    "scenario": scenario,
                    "tamper_start": "",
                    "tamper_end": "",
                    "expect_alert": "False",
                }
            )
        else:
            tamper_end = (
                attack + timedelta(minutes=10)
                if scenario == "S2"
                else gap_ends.get(filename, silence[1] if silence else attack)
            )
            labels.append(
                {
                    "file": filename,
                    "scenario": scenario,
                    "tamper_start": format_time(attack),
                    "tamper_end": format_time(tamper_end),
                    "expect_alert": "True",
                }
            )

    outputs.append(generate_maintenance_scenario(rng, known_hashes, out_dir))
    labels.append(
        {
            "file": "s5_maintenance.csv",
            "scenario": "S5",
            "tamper_start": "",
            "tamper_end": "",
            "expect_alert": "False",
        }
    )
    return outputs, labels


def main(argv=None):
    parser = argparse.ArgumentParser(description="Generate synthetic forensic logs.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="Write scenarios and labels here without generating normal_train.csv.",
    )
    args = parser.parse_args(argv)
    rng = random.Random(args.seed)
    known_hashes, real_bad_hash = load_driver_hashes()
    if args.out_dir is None:
        output_dir = ROOT / "data" / "raw"
        (normal_path, normal_rows) = generate_normal_train(rng, known_hashes)
        counts = [(normal_path, write_rows(normal_path, normal_rows))]
        labels_path = ROOT / "data" / "labeled" / "labels.csv"
    else:
        output_dir = args.out_dir
        if not output_dir.is_absolute():
            output_dir = ROOT / output_dir
        output_dir.mkdir(parents=True, exist_ok=True)
        counts = []
        labels_path = output_dir / "labels.csv"

    outputs, labels = generate_test_scenarios(
        rng, known_hashes, real_bad_hash, output_dir
    )
    counts.extend((path, write_rows(path, rows)) for path, rows in outputs)

    labels_path.parent.mkdir(parents=True, exist_ok=True)
    with labels_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["file", "scenario", "tamper_start", "tamper_end", "expect_alert"],
        )
        writer.writeheader()
        writer.writerows(labels)

    print("Generated files:")
    for path, row_count in counts:
        print(f"  {path}: {row_count} rows")
    print(f"  {labels_path}: {len(labels)} rows")


if __name__ == "__main__":
    main()
