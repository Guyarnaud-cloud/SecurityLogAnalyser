"""Create the first local administrator account."""
import getpass
from pathlib import Path
from storage.file_storage import FileStorage
from security.authentication import Authenticator


def main():
    """Prompt for credentials and create the first application user."""
    storage = FileStorage(Path(__file__).resolve().parent / "storage")
    auth = Authenticator(storage)
    print("Create a Security Log Analyser account")
    username = input("Username: ").strip()
    password = getpass.getpass("Password (at least 10 characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        print("Passwords do not match.")
        return
    try:
        auth.create_user(username, password)
        print("Account created. You can now run: python main.py")
    except (ValueError, OSError) as exc:
        print(f"Could not create account: {exc}")


if __name__ == "__main__":
    main()
