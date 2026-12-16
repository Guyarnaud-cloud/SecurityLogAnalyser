"""Represent an authenticated application user."""
from dataclasses import dataclass


@dataclass
class User:
    """Store a username and its password-hash information."""

    username: str
    salt: str
    password_hash: str
