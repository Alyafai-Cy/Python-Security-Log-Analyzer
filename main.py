

from pathlib import Path

from security_analyzer.parser import parse_log_file
from security_analyzer.detectors import (
    detect_brute_force,
    detect_password_spraying
)
from security_analyzer.reporter import generate_report


BASE_DIR = Path(__file__).resolve().parent

LOG_FILE = BASE_DIR / "data" / "security_v4.log"
REPORT_FILE = BASE_DIR / "reports" / "security_report.txt"

# Brute Force configuration
BRUTE_FORCE_THRESHOLD = 3
BRUTE_FORCE_WINDOW_SECONDS = 60

# Password Spraying configuration
PASSWORD_SPRAY_THRESHOLD = 5
PASSWORD_SPRAY_WINDOW_SECONDS = 300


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

    # Detect Brute Force attacks
    brute_force_alerts = detect_brute_force(
        events,
        threshold=BRUTE_FORCE_THRESHOLD,
        window_seconds=BRUTE_FORCE_WINDOW_SECONDS
    )

    # Detect Password Spraying attacks
    password_spraying_alerts = detect_password_spraying(
        events,
        threshold=PASSWORD_SPRAY_THRESHOLD,
        window_seconds=PASSWORD_SPRAY_WINDOW_SECONDS
    )

    # Combine all security alerts
    alerts = brute_force_alerts + password_spraying_alerts

    report = generate_report(
        events,
        alerts,
        invalid_lines
    )

    print(report)

    try:
        REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
        REPORT_FILE.write_text(report + "\n", encoding="utf-8")

    except OSError as error:
        print(f"[ERROR] Could not save report: {error}")
        raise SystemExit(1)

    print(f"\n[+] Report saved to: {REPORT_FILE}")


if __name__ == "__main__":
    main()
