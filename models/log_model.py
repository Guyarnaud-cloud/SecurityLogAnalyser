"""Represent one parsed security log event."""
from dataclasses import dataclass
from datetime import datetime


@dataclass
class LogRecord:
    """Store a timestamp, IP address, event and login outcome."""

    timestamp: datetime
    ip_address: str
    event: str
    status: str
