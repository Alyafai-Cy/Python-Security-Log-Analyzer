

from collections import defaultdict


def detect_brute_force(events, threshold=3, window_seconds=60):
    """
    Detect brute-force attacks using a sliding time window.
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



def detect_password_spraying(
    events,
    threshold=5,
    window_seconds=300
):
    """
    Detect possible password spraying activity.

    Triggers when one IP address targets multiple distinct
    usernames with failed login attempts within a time window.

    Legacy events without a username are ignored.
    """

    if threshold < 1:
        raise ValueError("Threshold must be at least 1.")

    if window_seconds < 0:
        raise ValueError("Window seconds cannot be negative.")

    failed_events = defaultdict(list)

    for event in events:
        username = event.get("username", "UNKNOWN")

        if (
            event["status"] == "FAILED"
            and username != "UNKNOWN"
        ):
            failed_events[event["ip_address"]].append(
                (event["timestamp"], username)
            )

    alerts = []

    for ip_address, attempts in failed_events.items():
        attempts.sort(key=lambda item: item[0])

        left = 0
        username_counts = {}
        max_accounts = 0
        max_attempts = 0

        for right in range(len(attempts)):
            timestamp, username = attempts[right]

            username_counts[username] = (
                username_counts.get(username, 0) + 1
            )

            while (
                timestamp - attempts[left][0]
            ).total_seconds() > window_seconds:

                old_username = attempts[left][1]
                username_counts[old_username] -= 1

                if username_counts[old_username] == 0:
                    del username_counts[old_username]

                left += 1

            account_count = len(username_counts)
            attempt_count = right - left + 1

            if (
                account_count > max_accounts
                or (
                    account_count == max_accounts
                    and attempt_count > max_attempts
                )
            ):
                max_accounts = account_count
                max_attempts = attempt_count

        if max_accounts >= threshold:
            alerts.append({
                "ip_address": ip_address,
                "targeted_accounts": max_accounts,
                "failed_attempts": max_attempts,
                "window_seconds": window_seconds,
                "alert_type": "PASSWORD_SPRAYING"
            })

    return alerts
