
from collections import defaultdict

THRESHOLD = 3

failed_attempts = defaultdict(int)
successful_attempts = defaultdict(int)

with open("security.log", "r") as file:
    for line in file:
        parts = line.strip().split(",")

        if len(parts) != 3:
            continue

        timestamp, ip_address, status = parts

        if status == "FAILED":
            failed_attempts[ip_address] += 1

        elif status == "SUCCESS":
            successful_attempts[ip_address] += 1

print("=" * 50)
print("       SECURITY LOG ANALYZER")
print("=" * 50)

print("\n[!] SUSPICIOUS ACTIVITY DETECTION")
print("-" * 50)

found_suspicious = False

for ip, count in failed_attempts.items():
    if count >= THRESHOLD:
        print(f"[ALERT] Suspicious IP: {ip}")
        print(f"        Failed Attempts: {count}")
        found_suspicious = True

if not found_suspicious:
    print("No suspicious activity detected.")

print("\n[+] ANALYSIS COMPLETED")


with open("security_report.txt", "w") as report:
    report.write("SECURITY ANALYSIS REPORT\n")
    report.write("========================\n\n")

    for ip, count in failed_attempts.items():
        if count >= THRESHOLD:
            report.write(f"ALERT: {ip}\n")
            report.write(f"Failed Attempts: {count}\n\n")

print("\n[+] Security report generated successfully!")

