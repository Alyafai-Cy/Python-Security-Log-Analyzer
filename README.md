# Python Security Log Analyzer

A modular Python-based Blue Team security tool that analyzes authentication logs, validates login events, and detects suspicious authentication activity using time-based detection algorithms.

## Project Overview

Python Security Log Analyzer is a cybersecurity project designed to demonstrate practical security monitoring, authentication log analysis, and basic Security Operations Center (SOC) detection techniques.

The application processes authentication logs, validates events, identifies suspicious login patterns, and generates a structured security analysis report.

Version 4 introduces username-aware log analysis and an additional detection mechanism for potential password spraying activity.

## Features

- Parse and validate authentication log entries.
- Support both IPv4 and IPv6 address validation.
- Support legacy and username-aware log formats.
- Validate usernames using configurable input rules.
- Identify successful and failed login attempts.
- Detect potential brute-force attacks using a sliding time window.
- Detect potential password spraying activity across multiple accounts.
- Analyze suspicious activity independently for each source IP address.
- Track invalid log entries.
- Generate structured security reports.
- Maintain a modular architecture for easier maintenance and expansion.
- Include automated unit tests for core components.

## Detection Mechanisms

### 1. Brute-Force Detection

The analyzer uses a sliding time-window algorithm to identify repeated failed login attempts from the same IP address.

Default configuration:

| Setting | Default Value |
|---|---:|
| Failed login threshold | 3 attempts |
| Detection window | 60 seconds |

An IP address triggers a brute-force alert when its failed login attempts reach or exceed the configured threshold within the detection window.

### 2. Password Spraying Detection

The analyzer identifies potential password spraying activity when one IP address generates failed login attempts against multiple distinct usernames within a defined time window.

Default configuration:

| Setting | Default Value |
|---|---:|
| Targeted account threshold | 5 accounts |
| Detection window | 300 seconds |

Legacy log entries without usernames and events with the username `UNKNOWN` are excluded from password spraying detection.

**Important:** These detection mechanisms identify suspicious patterns. They do not independently prove that an attack occurred or that an account was compromised. Further investigation is required.

## Log Formats

Version 4 supports two authentication log formats.

### Legacy Format (Version 3)

```text
YYYY-MM-DD HH:MM:SS,IP_ADDRESS,STATUS
```

Example:

```text
2026-12-11 10:00:01,192.168.1.10,FAILED
2026-12-11 10:00:05,192.168.1.10,FAILED
2026-12-11 10:00:09,192.168.1.10,FAILED
```

Legacy entries are assigned the username `UNKNOWN`.

### Username-Aware Format (Version 4)

```text
YYYY-MM-DD HH:MM:SS,IP_ADDRESS,USERNAME,STATUS
```

Example:

```text
2026-12-13 10:00:01,192.168.1.10,admin,FAILED
2026-12-13 10:00:05,192.168.1.10,admin,FAILED
2026-12-13 10:00:09,192.168.1.10,admin,FAILED
2026-12-13 10:03:20,192.168.1.40,admin,FAILED
2026-12-13 10:03:25,192.168.1.40,ahmed,FAILED
```

Supported authentication statuses:

- `FAILED`
- `SUCCESS`

## Project Structure

```text
Python-Security-Log-Analyzer/
│
├── archive/
│   └── version_2/
│       ├── main.py
│       └── test_analyzer.py
│
├── data/
│   ├── security.log
│   └── security_v4.log
│
├── reports/
│
├── security_analyzer/
│   ├── __init__.py
│   ├── validators.py
│   ├── parser.py
│   ├── detectors.py
│   └── reporter.py
│
├── tests/
│   ├── __init__.py
│   ├── test_parser.py
│   ├── test_detectors.py
│   └── test_reporter.py
│
├── main.py
├── README.md
└── .gitignore
```

## Technologies

- Python 3.13
- Python Standard Library
- `ipaddress` and `re` for input validation
- `datetime` for time-based analysis
- `unittest` for automated testing
- Git and GitHub for version control

## Installation and Usage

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

The application reads the configured sample log file:

```text
data/security_v4.log
```

It generates a security analysis report at:

```text
reports/security_report.txt
```

## Running Tests

Run the complete automated test suite:

```bash
python -m unittest discover -s tests -v
```

The test suite covers:

- Log parsing and format compatibility.
- IP address and username validation.
- Invalid and incomplete log entries.
- Brute-force detection.
- Password spraying detection.
- Time-window boundaries.
- Independent analysis of multiple IP addresses.
- Legacy events without usernames.
- Security report generation.

**Latest test result:** 26 tests passed.

## Sample Detection Output

Example alerts generated by the analyzer:

```text
[BRUTE_FORCE] IP: 192.168.1.10 | Failed attempts: 3 | Window: 60 seconds

[BRUTE_FORCE] IP: 192.168.1.40 | Failed attempts: 5 | Window: 60 seconds

[PASSWORD_SPRAYING] IP: 192.168.1.40 | Failed attempts: 5 | Window: 300 seconds | Targeted accounts: 5
```

## Disclaimer

This project uses sample authentication logs for educational and cybersecurity research purposes.

Detection results are based on predefined behavioral thresholds and should be treated as indicators for further investigation, not definitive proof of malicious activity.

## Author

**Hamzah Alyafai**

Cybersecurity Student | Qatar

GitHub: [Alyafai-C](https://github.com/Alyafai-C)

---

*Learning cybersecurity one project at a time.*