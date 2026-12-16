"""Read and parse security log files."""
from datetime import datetime
from models.log_model import LogRecord
from security.validator import validate_ip

# Format: 2026-12-16 08:30:00,192.0.2.10,LOGIN,FAILED
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_log_line(line, line_number=1):
    """Parse one comma-separated log line or raise ValueError."""
    parts = [part.strip() for part in line.split(",")]
    if len(parts) != 4:
        raise ValueError(f"Line {line_number}: expected 4 comma-separated fields.")
    timestamp_text, ip_address, event, status = parts
    try:
        timestamp = datetime.strptime(timestamp_text, TIMESTAMP_FORMAT)
    except ValueError as exc:
        raise ValueError(f"Line {line_number}: invalid timestamp.") from exc
    if not validate_ip(ip_address):
        raise ValueError(f"Line {line_number}: invalid IP address.")
    if not event or status.upper() not in {"FAILED", "FAILURE", "SUCCESS", "OK"}:
        raise ValueError(f"Line {line_number}: invalid event or status.")
    return LogRecord(timestamp, ip_address, event.upper(), status.upper())


def read_log_file(file_path):
    """Read valid records; skip blank lines and report malformed lines."""
    records = []
    errors = []
    try:
        with open(file_path, "r", encoding="utf-8") as log_file:
            for number, line in enumerate(log_file, start=1):
                if not line.strip():
                    continue
                try:
                    records.append(parse_log_line(line, number))
                except ValueError as exc:
                    errors.append(str(exc))
    except OSError as exc:
        raise OSError(f"Unable to open log file: {exc}") from exc
    if not records and errors:
        raise ValueError("No valid log records were found. " + "; ".join(errors[:3]))
    return records
