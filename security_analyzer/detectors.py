
from collections import defaultdict


def detect_brute_force(events, threshold=3, window_seconds=60):
    """
    Detect brute-force attacks using a sliding time window.

    Returns one alert per IP address, containing the maximum
    number of failed attempts found within the configured window.
    """

    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")

    if window_seconds < 0:
        raise ValueError("Window seconds cannot be negative.")

    failed_events = defaultdict(list)

    for event in events:
        if event["status"] == "FAILED":
            ip_address = event["ip_address"]
            timestamp = event["timestamp"]

            failed_events[ip_address].append(timestamp)

    alerts = []

    for ip_address, timestamps in failed_events.items():
        timestamps.sort()

        left = 0
        max_attempts = 0

        for right in range(len(timestamps)):

            while (
                timestamps[right] - timestamps[left]
            ).total_seconds() > window_seconds:
                left += 1

            attempt_count = right - left + 1

            max_attempts = max(
                max_attempts,
                attempt_count
            )

        if max_attempts >= threshold:
            alerts.append({
                "ip_address": ip_address,
                "failed_attempts": max_attempts,
                "window_seconds": window_seconds,
                "alert_type": "BRUTE_FORCE"
            })

    return alerts