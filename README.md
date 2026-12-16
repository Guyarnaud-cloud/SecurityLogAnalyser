# Security Log Analyser

A Python desktop application that reads security log files, counts failed and successful login events, detects IP addresses with repeated failed logins, and exports reports.

## Features

- Read comma-separated security log files.
- Validate IPv4 and IPv6 addresses.
- Count successful and failed login attempts.
- Flag IP addresses with 5 or more failures (configurable).
- Authenticate users using salted PBKDF2-HMAC-SHA256 password hashes.
- Record important actions in an audit log.
- Save analysis as JSON and export suspicious IPs as CSV.
- Run automatic unit tests.

## Requirements

- Python 3.10 or newer recommended.
- Tkinter (normally included with standard Windows Python installations).
- No third-party packages are required.

## Installation on Windows

1. Install Python from https://www.python.org/downloads/.
2. During installation, select **Add Python to PATH**.
3. Download or clone this repository.
4. Open Command Prompt in the project folder.

## First-time setup

```bash
python setup_admin.py
```

Create a username and a strong password of at least 10 characters.

## Run the application

```bash
python main.py
```

Log in using the account you created. Click **Open log file**, select `storage/logs.txt`, and click **Analyse logs**.

## Log file format

Each non-empty line must contain four comma-separated fields:

```text
YYYY-MM-DD HH:MM:SS,IP_ADDRESS,EVENT,STATUS
```

Example:

```text
2026-12-16 08:30:00,192.0.2.10,LOGIN,FAILED
```

Allowed statuses are `FAILED`, `FAILURE`, `SUCCESS`, and `OK`. Invalid lines are skipped. The program reports an error if no valid records are found.

## Run tests

From the project root:

```bash
python -m unittest discover -s tests -v
```

## Project structure

- `main.py` - Tkinter graphical application.
- `models/` - data models.
- `security/` - authentication, IP validation and analysis.
- `storage/` - log reading, JSON/CSV storage and audit logging.
- `tests/` - automatic tests.
- `setup_admin.py` - create a local user account.

## Security notes

- Passwords are not stored in plain text; PBKDF2-HMAC-SHA256 with a random salt is used.
- Local account data, audit logs and generated analysis data are excluded from Git.
- This is an educational log-analysis application. It does not block network traffic or replace a production SIEM.

## Author

NDUWIMANA GUY ARNAUD
NKURUNZIZA FLEURY
CHRIS ALBAN

## Date

16/12/2026
