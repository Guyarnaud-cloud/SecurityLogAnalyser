"""Write security-relevant application events to an audit log."""
from datetime import datetime, timezone
from pathlib import Path


class AuditLogger:
    """Append timestamped actions to a local audit file."""

    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, username, action):
        """Append one audit event; do not store passwords or secrets."""
        timestamp = datetime.now(timezone.utc).isoformat()
        safe_user = str(username).replace(",", "_").replace("\n", "_")
        safe_action = str(action).replace(",", "_").replace("\n", "_")
        with self.path.open("a", encoding="utf-8") as audit_file:
            audit_file.write(f"{timestamp},{safe_user},{safe_action}\n")
