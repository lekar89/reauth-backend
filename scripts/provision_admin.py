"""Create a local demo administrator without putting a password in shell history."""

import argparse
from getpass import getpass
import os
from uuid import uuid4

import psycopg

from app.admin_passwords import hash_password


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision a local administrator account")
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--role", choices=["admin_operator", "security_admin"], required=True)
    args = parser.parse_args()

    database_url = os.environ.get("BACKEND_DATABASE_URL")
    if not database_url:
        raise SystemExit("Set BACKEND_DATABASE_URL first.")
    password = getpass("Administrator password (12 characters or more): ")
    if len(password) < 12:
        raise SystemExit("Password is too short.")
    if password != getpass("Repeat password: "):
        raise SystemExit("Passwords do not match.")

    with psycopg.connect(database_url) as conn:
        client = conn.execute(
            "SELECT 1 FROM corporate_clients WHERE id = %s AND active",
            (args.client_id,),
        ).fetchone()
        if client is None:
            raise SystemExit("Active corporate client does not exist.")
        existing = conn.execute(
            "SELECT 1 FROM admin_accounts WHERE lower(email) = lower(%s)",
            (args.email.strip(),),
        ).fetchone()
        if existing:
            raise SystemExit("Administrator email already exists.")
        conn.execute(
            """INSERT INTO admin_accounts
               (id, client_id, email, password_hash, role)
               VALUES (%s, %s, %s, %s, %s)""",
            (uuid4(), args.client_id, args.email.strip(), hash_password(password), args.role),
        )
    print("Administrator account created. The password was not printed or stored as plain text.")


if __name__ == "__main__":
    main()
