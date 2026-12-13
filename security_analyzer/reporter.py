
from datetime import datetime


def generate_report(events, alerts, invalid_lines):
    """
    Generate a security analysis report.
    """

    total_attempts = len(events)

    failed_attempts = sum(
        1 for event in events
        if event["status"] == "FAILED"
    )

    successful_attempts = sum(
        1 for event in events
        if event["status"] == "SUCCESS"
    )

    unique_ips = {
        event["ip_address"]
        for event in events
    }

    report = []

    report.append("=" * 50)
    report.append("SECURITY LOG ANALYSIS REPORT")
    report.append("=" * 50)

    report.append(
        f"Generated at: {datetime.now()}"
    )

    report.append(f"Total attempts: {total_attempts}")
    report.append(f"Failed attempts: {failed_attempts}")
    report.append(f"Successful attempts: {successful_attempts}")
    report.append(f"Unique IP addresses: {len(unique_ips)}")
    report.append(f"Invalid log lines: {invalid_lines}")

    report.append("-" * 50)
    report.append("SECURITY ALERTS")
    report.append("-" * 50)

    if not alerts:
        report.append("No suspicious activity detected.")

    for alert in alerts:

        alert_line = (
            f"[{alert['alert_type']}] "
            f"IP: {alert['ip_address']} | "
            f"Failed attempts: {alert['failed_attempts']} | "
            f"Window: {alert['window_seconds']} seconds"
        )

        if alert["alert_type"] == "PASSWORD_SPRAYING":
            alert_line += (
                f" | Targeted accounts: "
                f"{alert['targeted_accounts']}"
            )

        report.append(alert_line)

    report.append("=" * 50)

    return "\n".join(report)
