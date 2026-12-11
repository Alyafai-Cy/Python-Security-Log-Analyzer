
# 🛡️ Python Security Log Analyzer

A beginner-friendly cybersecurity project built with Python to analyze login logs and identify suspicious authentication activity.

## 📌 Project Overview

This tool analyzes login activity records and detects IP addresses with repeated failed login attempts.

It is designed as a learning project to understand basic Blue Team and Security Operations Center (SOC) concepts.

## 🚀 Features

- Read security log files.
- Identify successful and failed login attempts.
- Count failed attempts for each IP address.
- Detect suspicious activity using a configurable threshold.
- Generate a security analysis report.

## 🛠️ Technologies

- Python 3.13
- Git
- GitHub

## 📂 Project Structure

```text
Python-Security-Log-Analyzer/
├── main.py
├── security.log
├── security_report.txt
├── README.md
└── .gitignore
```

## ⚙️ Installation

Clone the repository:

```bash
git clone https://github.com/Alyafai-C/Python-Security-Log-Analyzer.git
```

Navigate to the project directory:

```bash
cd Python-Security-Log-Analyzer
```

Run the analyzer:

```bash
python main.py
```

## 🔍 Detection Logic

The default threshold is 3 failed login attempts.

IP addresses reaching or exceeding this threshold are flagged for further investigation.

## ⚠️ Disclaimer

This project uses sample log data for educational purposes only.

A high number of failed login attempts does not necessarily indicate a successful attack.

## 👨‍💻 Author

Hamzah Alyafai

Cybersecurity Student | Qatar

GitHub: https://github.com/Alyafai-C

---

Learning cybersecurity one project at a time.
