# Python Security Log Analyzer

A modular Python-based Blue Team security tool that analyzes authentication logs and detects suspicious login activity using time-based brute-force detection.

## Project Overview

Python Security Log Analyzer is a cybersecurity project designed to help understand security monitoring, log analysis, and basic Security Operations Center (SOC) detection techniques.

The application processes authentication logs, validates events, identifies repeated failed login attempts, and generates a structured security report.

## Features

- Parse and validate authentication log entries.
- Support IPv4 and IPv6 address validation.
- Identify successful and failed login attempts.
- Detect potential brute-force activity using a sliding time window.
- Analyze failed login attempts independently for each IP address.
- Identify and count invalid log entries.
- Generate a structured security analysis report.
- Modular architecture for easier maintenance and future expansion.
- Automated unit tests for core components.

## Detection Logic

The analyzer uses a sliding time-window algorithm to identify repeated failed login attempts.

Default configuration:

| Setting | Default Value |
|---|---:|
| Failed login threshold | 3 attempts |
| Detection window | 60 seconds |

An IP address triggers a brute-force alert when its failed login attempts reach or exceed the configured threshold within the detection window.

These alerts indicate suspicious activity and require further investigation. They do not independently prove that an attack was successful.

## Project Structure

```text
Python-Security-Log-Analyzer/
│
├── archive/
└── version_2/
    ├── main.py
    └── test_analyzer.py
│
├── data/
│   └── security.log
│
├── reports/
│   └── security_report.txt
│
├── security_analyzer/
│   ├── __init__.py
│   ├── validators.py
│   ├── parser.py
│   ├── detectors.py
│   └── reporter.py
│
├── tests/
│   ├── test_parser.py
│   ├── test_detectors.py
│   └── test_reporter.py
│
├── main.py
├── main_v2_backup.py
├── README.md
└── .gitignore
```

Generated reports and temporary Python files are excluded from version control.

## Technologies

- Python 3.13
- Git
- GitHub
- Python unittest framework

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/Alyafai-C/Python-Security-Log-Analyzer.git
```

### 2. Navigate to the project directory

```bash
cd Python-Security-Log-Analyzer
```

### 3. Run the analyzer

```bash
python main.py
```

The application reads the sample log file from `data/security.log` and generates its report in `reports/security_report.txt`.

## Running Tests

Run the automated test suite:

```bash
python -m unittest discover -s tests -v
```

The tests cover log parsing, input validation, brute-force detection, and report generation.

## Sample Log Format

Each log entry follows this format:

```text
YYYY-MM-DD HH:MM:SS,IP_ADDRESS,STATUS
```

Example:

```text
2026-12-11 10:00:01,192.168.1.10,FAILED
2026-12-11 10:00:05,192.168.1.10,FAILED
2026-12-11 10:00:09,192.168.1.10,FAILED
2026-12-11 10:01:15,192.168.1.20,SUCCESS
```

Supported authentication statuses:

- `FAILED`
- `SUCCESS`

## Disclaimer

This project uses sample authentication logs for educational and research purposes.

A high number of failed login attempts may indicate suspicious behavior, but it does not necessarily confirm a successful attack.

## Author

**Hamzah Alyafai**

Cybersecurity Student | Qatar

GitHub: [Alyafai-C](https://github.com/Alyafai-C)

---

*Learning cybersecurity one project at a time.*