"""Save and load application data in JSON and CSV formats."""
import csv
import json
from pathlib import Path


class FileStorage:
    """Handle JSON user data and analysis report exports."""

    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.users_path = self.directory / "users.json"

    def load_users(self):
        """Load user records, returning an empty dictionary on first run."""
        if not self.users_path.exists():
            return {}
        try:
            data = json.loads(self.users_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("User storage must contain a JSON object.")
            return data
        except (json.JSONDecodeError, OSError) as exc:
            raise ValueError(f"Cannot read user storage: {exc}") from exc

    def save_users(self, users):
        """Write user records to the local JSON file."""
        self.users_path.write_text(
            json.dumps(users, indent=4), encoding="utf-8"
        )

    def save_json(self, filename, data):
        """Save a JSON report inside the storage directory."""
        self.write_json_path(self.directory / filename, data)

    @staticmethod
    def write_json_path(path, data):
        """Write JSON data to a specified path."""
        Path(path).write_text(json.dumps(data, indent=4), encoding="utf-8")

    @staticmethod
    def export_suspicious_csv(path, suspicious_ips):
        """Export suspicious IP addresses and failure counts to CSV."""
        with open(path, "w", newline="", encoding="utf-8") as output:
            writer = csv.writer(output)
            writer.writerow(["ip_address", "failed_attempts", "status"])
            for ip, count in sorted(suspicious_ips.items()):
                writer.writerow([ip, count, "Suspicious"])
