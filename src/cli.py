import sys
import webbrowser
from pathlib import Path

import pandas as pd


ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT / "src"
RAW_DIR = ROOT / "data" / "raw"
REPORTS_DIR = ROOT / "reports"
SCENARIO_FILES = [
    "s0_normal.csv",
    "s1_sysmon_stopped.csv",
    "s2_defender_off.csv",
    "s3_logs_cleared.csv",
    "s4_driver_chain.csv",
    "s5_maintenance.csv",
]
LEVEL_RANK = {"LOW": 0, "MEDIUM": 1, "MEDIUM-HIGH": 2, "HIGH": 3}

sys.path.insert(0, str(SRC_DIR))

import main as pipeline
from correlator import alerts
from detector import train_model
from features import build_features
from parser import load_logs

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel

    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

if RICH_AVAILABLE:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    CONSOLE = Console(
        force_terminal=True,
        color_system="standard",
        legacy_windows=False,
        safe_box=False,
    )
    try:
        from rich.progress import Progress, SpinnerColumn, TextColumn
    except ImportError:
        Progress = None
        SpinnerColumn = None
        TextColumn = None
else:
    CONSOLE = None
    Progress = None
    SpinnerColumn = None
    TextColumn = None

def _print(message="", style=None):
    if RICH_AVAILABLE:
        CONSOLE.print(message, style=style)
    else:
        print(message)


def _print_ascii_box(lines):
    width = max((len(line) for line in lines), default=0)
    border = f"+-{'-' * width}-+"
    print(border)
    for line in lines:
        print(f"| {line.ljust(width)} |")
    print(border)


def _print_banner():
    title = "Windows Security-Tool Blinding Detector"
    subtitle = (
        "Offline forensic tool - detects when attackers blind Windows security "
        "monitoring (MITRE ATT&CK T1562.001)"
    )
    if RICH_AVAILABLE:
        CONSOLE.print(
            Panel.fit(
                f"[bold cyan]{title}[/bold cyan]\n{subtitle}",
                border_style="cyan",
                padding=(1, 2),
            )
        )
    else:
        _print_ascii_box([title, subtitle])


def _print_menu():
    choices = [
        ("1", "Analyze a single log file"),
        ("2", "Run all test scenarios (s0-s5)"),
        ("3", "Train the AI model"),
        ("4", "View a previously generated report"),
        ("5", "About / how this tool works"),
        ("0", "Exit"),
    ]
    if RICH_AVAILABLE:
        table = Table(
            title="Main menu",
            header_style="bold cyan",
            border_style="cyan",
        )
        table.add_column("Option", style="bold cyan", justify="right")
        table.add_column("Action")
        for number, action in choices:
            table.add_row(number, action)
        CONSOLE.print(table)
    else:
        _print_ascii_box(
            ["Main menu", *[f"{number}. {action}" for number, action in choices]]
        )


def _pause():
    _print("[dim]Press Enter to return to menu[/dim]" if RICH_AVAILABLE else
           "Press Enter to return to menu")
    try:
        input()
    except EOFError:
        pass


def _show_error(message):
    if RICH_AVAILABLE:
        CONSOLE.print(
            Panel.fit(str(message), title="Error", border_style="red")
        )
    else:
        print(f"[ERROR] {message}")


def _show_warning(message):
    _print(f"[yellow]{message}[/yellow]" if RICH_AVAILABLE else
           f"[WARNING] {message}")


def _show_success(message):
    _print(f"[green]{message}[/green]" if RICH_AVAILABLE else
           f"[OK] {message}")


def _with_progress(message, operation):
    if not RICH_AVAILABLE or Progress is None or not sys.stdout.isatty():
        if RICH_AVAILABLE:
            _print(f"[cyan]{message}...[/cyan]")
        else:
            print(f"{message}...")
        return operation()

    with Progress(
        SpinnerColumn(spinner_name="line", style="cyan"),
        TextColumn("[cyan]{task.description}"),
        console=CONSOLE,
        transient=True,
    ) as progress:
        task_id = progress.add_task(message, total=None)
        result = operation()
        progress.update(task_id, description=f"{message} complete")
    return result


def _train():
    training_file = RAW_DIR / "normal_train.csv"
    events = load_logs(training_file)
    features = build_features(events, window_minutes=1)
    model = train_model(features, contamination=0.01)
    return model, len(events), len(features)


def _read_model_with_progress():
    return _with_progress(
        "Loading normal training logs and training the model",
        _train,
    )


def _risk_style(level):
    return {
        "HIGH": "red",
        "MEDIUM-HIGH": "orange3",
        "MEDIUM": "yellow",
        "LOW": "blue",
    }.get(level, "green")


def _highest_chain(chains):
    if not chains:
        return None
    return max(
        chains,
        key=lambda chain: LEVEL_RANK.get(chain.get("level"), -1),
    )


def _show_analysis(chains, report_path):
    highest = _highest_chain(chains)
    if highest is None:
        level_text = "No chains found"
        summary = "No tampering evidence found."
        panel_style = "green"
    else:
        level_text = highest["level"]
        summary = highest.get("summary", "A monitoring event chain was found.")
        panel_style = _risk_style(level_text)

    if RICH_AVAILABLE:
        content = (
            f"[bold]Risk level:[/] [{panel_style}]{level_text}[/]\n"
            "[bold]Technique:[/] T1562.001 - Impair Defenses: Disable or Modify Tools\n"
            f"Summary: {summary}"
        )
        CONSOLE.print(
            Panel.fit(
                content,
                title="Analysis result",
                border_style=panel_style,
                padding=(1, 2),
            )
        )
        table = Table(
            title="Correlator chains",
            header_style="bold cyan",
        )
        table.add_column("Start (UTC)")
        table.add_column("End (UTC)")
        table.add_column("Level")
        table.add_column("Score", justify="right")
        table.add_column("Evidence types", overflow="fold")
        for chain in chains:
            evidence = ", ".join(
                dict.fromkeys(item["type"] for item in chain["evidence"])
            )
            table.add_row(
                chain["start"].strftime("%Y-%m-%d %H:%M:%SZ"),
                chain["end"].strftime("%Y-%m-%d %H:%M:%SZ"),
                f"[{_risk_style(chain['level'])}]{chain['level']}[/]",
                str(chain["score"]),
                evidence,
            )
        CONSOLE.print(table)
        report_label = report_path.relative_to(ROOT)
        CONSOLE.print(f"[cyan]HTML report: {report_label}[/cyan]")
    else:
        lines = [
            "Analysis result",
            f"Risk level: {level_text}",
            "Technique: T1562.001 - Impair Defenses: Disable or Modify Tools",
            f"Summary: {summary}",
            "Correlator chains",
        ]
        for chain in chains:
            evidence = ", ".join(
                dict.fromkeys(item["type"] for item in chain["evidence"])
            )
            lines.append(
                f"{chain['start']} | {chain['end']} | {chain['level']} | "
                f"{chain['score']} | {evidence}"
            )
        lines.append(f"HTML report: {report_path.relative_to(ROOT)}")
        _print_ascii_box(lines)


def _choose_log_file():
    files = sorted(RAW_DIR.glob("*.csv"))
    print(f"CSV files in {RAW_DIR}:")
    for index, path in enumerate(files, start=1):
        print(f"  {index}. {path.relative_to(ROOT)}")
    custom_number = len(files) + 1
    print(f"  {custom_number}. Enter a custom path")
    choice = input("Choose a number or type a path: ").strip()
    if choice.isdigit():
        number = int(choice)
        if 1 <= number <= len(files):
            return files[number - 1]
        if number == custom_number:
            choice = input("Custom CSV path: ").strip()
        else:
            raise ValueError("That file number is not in the list.")
    if not choice:
        raise ValueError("No file path was entered.")
    path = Path(choice).expanduser()
    if not path.is_absolute():
        path = (Path.cwd() / path).resolve()
    return path


def _analyze_single():
    try:
        source = _choose_log_file()
        model, _, _ = _read_model_with_progress()
        chains, _, report_path = _with_progress(
            "Parsing, scoring, correlating, and writing the report",
            lambda: pipeline._analyze(source, model, REPORTS_DIR),
        )
        _show_analysis(chains, report_path)
        answer = input("Open this report in the browser now? [y/N]: ").strip()
        if answer.casefold() in {"y", "yes"}:
            opened = webbrowser.open(report_path.resolve().as_uri())
            if opened:
                _show_success("Opened the HTML report in your browser.")
            else:
                _show_warning("The operating system did not open the browser.")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        UnicodeError,
        pd.errors.ParserError,
        pd.errors.EmptyDataError,
    ) as error:
        _show_error(f"Could not analyze the selected file: {error}")


def _show_scenario_table(rows):
    if RICH_AVAILABLE:
        table = Table(
            title="Scenario results",
            header_style="bold cyan",
            border_style="cyan",
        )
        table.add_column("File")
        table.add_column("Chains found", justify="right")
        table.add_column("Highest level")
        table.add_column("Alert")
        for filename, count, level, has_alert in rows:
            style = _risk_style(level)
            alert_text = "[green]✓ yes[/green]" if has_alert else "[red]✗ no[/red]"
            table.add_row(
                filename,
                str(count),
                f"[{style}]{level}[/]" if level != "None" else level,
                alert_text,
            )
        CONSOLE.print(table)
    else:
        lines = ["File | Chains | Highest | Alert"]
        for filename, count, level, has_alert in rows:
            marker = "YES" if has_alert else "NO"
            lines.append(f"{filename} | {count} | {level} | {marker}")
        _print_ascii_box(lines)


def _run_all_scenarios():
    try:
        model, _, _ = _read_model_with_progress()
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        UnicodeError,
        pd.errors.ParserError,
        pd.errors.EmptyDataError,
    ) as error:
        _show_error(f"Could not train the model: {error}")
        return

    rows = []
    for filename in SCENARIO_FILES:
        path = RAW_DIR / filename
        if not path.is_file():
            _show_warning(f"Skipping missing scenario file: {path}")
            continue
        try:
            chains, _, _ = _with_progress(
                f"Analyzing {filename}",
                lambda path=path: pipeline._analyze(path, model, REPORTS_DIR),
            )
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            UnicodeError,
            pd.errors.ParserError,
            pd.errors.EmptyDataError,
        ) as error:
            _show_warning(f"Skipping {filename}: {error}")
            continue
        highest = _highest_chain(chains)
        level = highest["level"] if highest else "None"
        rows.append((filename, len(chains), level, bool(alerts(chains))))

    _show_scenario_table(rows)
    _show_success("Reports saved in reports/.")


def _train_menu_action():
    try:
        _, row_count, window_count = _read_model_with_progress()
        _show_success(
            f"Model trained on normal_train.csv: {row_count} rows, "
            f"{window_count} one-minute windows."
        )
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        UnicodeError,
        pd.errors.ParserError,
        pd.errors.EmptyDataError,
    ) as error:
        _show_error(f"Could not train the model: {error}")


def _view_report():
    reports = sorted(REPORTS_DIR.glob("*.html"))
    if not reports:
        _show_warning(f"No HTML reports found in {REPORTS_DIR}.")
        return
    if RICH_AVAILABLE:
        table = Table(title="Generated HTML reports", header_style="bold cyan")
        table.add_column("Option", justify="right", style="cyan")
        table.add_column("Report")
        for index, path in enumerate(reports, start=1):
            table.add_row(str(index), str(path.relative_to(ROOT)))
        CONSOLE.print(table)
    else:
        for index, path in enumerate(reports, start=1):
            print(f"  {index}. {path.relative_to(ROOT)}")
    choice = input("Choose a report number: ").strip()
    try:
        selected = int(choice)
        if selected < 1 or selected > len(reports):
            raise ValueError
    except ValueError:
        _show_error("Choose a valid report number.")
        return
    path = reports[selected - 1]
    try:
        if webbrowser.open(path.resolve().as_uri()):
            _show_success(f"Opened {path}.")
        else:
            _show_warning(f"The operating system did not open {path}.")
    except OSError as error:
        _show_error(f"Could not open the report: {error}")


def _about():
    message = (
        "The driver checker compares loaded driver hashes and names with "
        "known vulnerable-driver data. The AI learns normal log patterns "
        "and flags unusual quiet periods. The correlator joins those clues "
        "and Windows events into a plain-English alert with a risk score."
    )
    if RICH_AVAILABLE:
        CONSOLE.print(
            Panel.fit(
                message,
                title="About this tool",
                border_style="cyan",
                padding=(1, 2),
            )
        )
    else:
        _print_ascii_box(["About this tool", message])


def main():
    _print_banner()
    try:
        while True:
            _print_menu()
            choice = input("Select an option: ").strip()
            if choice == "0":
                _show_success("Goodbye.")
                return
            actions = {
                "1": _analyze_single,
                "2": _run_all_scenarios,
                "3": _train_menu_action,
                "4": _view_report,
                "5": _about,
            }
            action = actions.get(choice)
            if action is None:
                _show_warning("Choose one of the listed menu numbers.")
                _pause()
                continue
            action()
            _pause()
    except (KeyboardInterrupt, EOFError):
        _print("\n[green]Exiting cleanly.[/green]" if RICH_AVAILABLE else
               "\nExiting cleanly.")


if __name__ == "__main__":
    main()
