"""Analyse login events and identify IP addresses with repeated failures."""
from collections import Counter


class LogAnalyser:
    """Count login events and flag IPs at or above a failure threshold."""

    def __init__(self, threshold=5):
        if not isinstance(threshold, int) or threshold < 1:
            raise ValueError("Threshold must be a positive integer.")
        self.threshold = threshold

    def analyse(self, records):
        """Return totals and suspicious IP addresses for parsed records."""
        failures = Counter()
        successful = 0
        failed = 0
        for record in records:
            status = record.status.strip().lower()
            if status in {"failed", "failure", "fail"}:
                failed += 1
                failures[record.ip_address] += 1
            elif status in {"success", "successful", "ok"}:
                successful += 1
        suspicious = {
            ip: count for ip, count in failures.items()
            if count >= self.threshold
        }
        return {
            "total_events": len(records),
            "successful_logins": successful,
            "failed_logins": failed,
            "suspicious_ips": suspicious,
            "failure_threshold": self.threshold
        }
