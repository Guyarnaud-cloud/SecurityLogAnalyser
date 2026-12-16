"""Create users and verify passwords using salted PBKDF2 hashes."""
import hashlib
import hmac
import secrets

from config import PASSWORD_ITERATIONS


class Authenticator:
    """Manage local application authentication."""

    def __init__(self, storage):
        self.storage = storage

    @staticmethod
    def _hash_password(password, salt):
        """Derive a password hash; the original password is never stored."""
        return hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"),
            bytes.fromhex(salt), PASSWORD_ITERATIONS
        ).hex()

    def create_user(self, username, password):
        """Create a user if inputs are valid and the username is unused."""
        username = username.strip()
        if len(username) < 3:
            raise ValueError("Username must contain at least 3 characters.")
        if len(password) < 10:
            raise ValueError("Password must contain at least 10 characters.")
        users = self.storage.load_users()
        if username in users:
            raise ValueError("That username already exists.")
        salt = secrets.token_hex(16)
        users[username] = {
            "salt": salt,
            "password_hash": self._hash_password(password, salt)
        }
        self.storage.save_users(users)

    def authenticate(self, username, password):
        """Return True when the supplied credentials match a stored user."""
        users = self.storage.load_users()
        user = users.get(username)
        if not user or not isinstance(password, str):
            return False
        try:
            candidate = self._hash_password(password, user["salt"])
            return hmac.compare_digest(candidate, user["password_hash"])
        except (KeyError, TypeError, ValueError):
            return False
