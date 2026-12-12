
import ipaddress
from collections import defaultdict

THRESHOLD = 3


def is_valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def analyze_logs(filename="security.log"):
    failed_attempts = defaultdict(int)
    successful_attempts = defaultdict(int)

    with open(filename, "r") as file:
        for line in file:
            parts = line.strip().split(",")

            if len(parts) != 3:
                continue

            timestamp, ip_address, status = parts

            if not is_valid_ip(ip_address):
                print(f"[WARNING] Invalid IP address: {ip_address}")
                continue

            if status == "FAILED":
                failed_attempts[ip_address] += 1

            elif status == "SUCCESS":
                successful_attempts[ip_address] += 1

    return failed_attempts, successful_attempts


def main():
    try:
        failed_attempts, successful_attempts = analyze_logs()

    except FileNotFoundError:
        print("[ERROR] security.log file was not found!")
        raise SystemExit(1)

    total_failed = sum(failed_attempts.values())
    total_successful = sum(successful_attempts.values())
    total_attempts = total_failed + total_successful

    total_ips = len(set(failed_attempts) | set(successful_attempts))

    sorted_ips = sorted(
        failed_attempts.items(),
        key=lambda item: item[1],
        reverse=True
    )

    print("=" * 50)
    print("       SECURITY LOG ANALYZER")
    print("=" * 50)

    print("\n[+] SECURITY STATISTICS")
    print("-" * 50)
    print(f"Total Login Attempts: {total_attempts}")
    print(f"Successful Attempts: {total_successful}")
    print(f"Failed Attempts: {total_failed}")
    print(f"Unique IP Addresses: {total_ips}")

    print("\n[!] SUSPICIOUS ACTIVITY DETECTION")
    print("-" * 50)

    found_suspicious = False

    for ip, count in sorted_ips:
        if count >= THRESHOLD:
            print(f"[ALERT] Suspicious IP: {ip}")
            print(f"        Failed Attempts: {count}")
            found_suspicious = True

    if not found_suspicious:
        print("No suspicious activity detected.")

    print("\n[+] ANALYSIS COMPLETED")

    with open("security_report.txt", "w") as report:
        report.write("=" * 50 + "\n")
        report.write("        SECURITY ANALYSIS REPORT\n")
        report.write("=" * 50 + "\n\n")

        report.write("[+] SECURITY STATISTICS\n")
        report.write("-" * 50 + "\n")
        report.write(f"Total Login Attempts: {total_attempts}\n")
        report.write(f"Successful Attempts: {total_successful}\n")
        report.write(f"Failed Attempts: {total_failed}\n")
        report.write(f"Unique IP Addresses: {total_ips}\n\n")

        report.write("[!] SUSPICIOUS IP ADDRESSES\n")
        report.write("-" * 50 + "\n")

        for ip, count in sorted_ips:
            if count >= THRESHOLD:
                report.write(f"IP Address: {ip}\n")
                report.write(f"Failed Attempts: {count}\n\n")

    print("\n[+] Advanced security report generated successfully!")


if __name__ == "__main__":
    main()
