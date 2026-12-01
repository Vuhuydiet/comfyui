#!/usr/bin/env python3
"""Create or reset a local ComfyUI gateway administrator account."""

import argparse
import getpass
import os
import sys

from app.auth import AuthManager, auth_database_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="default", help="Auth database path, or 'default' under --user-directory")
    parser.add_argument("--user-directory", default=os.path.join(os.getcwd(), "user"))
    parser.add_argument("username")
    args = parser.parse_args()

    password = getpass.getpass("New password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        parser.error("Passwords do not match")

    database = auth_database_path(args.database, args.user_directory)
    manager = AuthManager(database, args.user_directory)
    created = False
    with manager._connection() as connection:
        cursor = connection.execute(
            "UPDATE auth_users SET password_hash = ?, enabled = 1, is_admin = 1, token_version = token_version + 1 WHERE username = ?",
            (manager._hash_password(password), args.username),
        )
        created = cursor.rowcount == 0
        connection.execute(
            "UPDATE auth_refresh_tokens SET revoked = 1 WHERE username = ?",
            (args.username,),
        )
    if created:
        manager.create_user(args.username, password, is_admin=True)
    sys.stdout.write(f"Administrator account reset: {args.username}\n")


if __name__ == "__main__":
    main()
