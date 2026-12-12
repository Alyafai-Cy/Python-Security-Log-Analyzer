
from pathlib import Path

from security_analyzer.parser import parse_log_file
from security_analyzer.detectors import detect_brute_force
from security_analyzer.reporter import generate_report


BASE_DIR = Path(__file__).resolve().parent

LOG_FILE = BASE_DIR / "data" / "security.log"
REPORT_FILE = BASE_DIR / "reports" / "security_report.txt"

THRESHOLD = 3
WINDOW_SECONDS = 60


def main():
    print("=" * 50)
    print("          SECURITY LOG ANALYZER")
    print("=" * 50)

    try:
        events, invalid_lines = parse_log_file(LOG_FILE)

    except FileNotFoundError:
        print(f"[ERROR] Log file not found: {LOG_FILE}")
        raise SystemExit(1)

    except PermissionError:
        print("[ERROR] Permission denied while reading the log file.")
        raise SystemExit(1)

    alerts = detect_brute_force(
        events,
        threshold=THRESHOLD,
        window_seconds=WINDOW_SECONDS
    )

    report = generate_report(
        events,
        alerts,
        invalid_lines
    )

    print(report)

    try:
        REPORT_FILE.write_text(report + "\n", encoding="utf-8")

    except OSError as error:
        print(f"[ERROR] Could not save report: {error}")
        raise SystemExit(1)

    print(f"\n[+] Report saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()