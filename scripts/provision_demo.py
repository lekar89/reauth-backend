"""Create one demo client, user and device; print credentials once.

This script is for a local test database. It is not an administrator API.
"""

import os
import secrets
from uuid import uuid4

import psycopg

from app.store import token_hash


def main() -> None:
    database_url = os.environ.get("BACKEND_DATABASE_URL")
    if not database_url:
        raise SystemExit("Set BACKEND_DATABASE_URL before provisioning demo data.")

    client_id = "demo-portal"
    external_user_id = "employee-1"
    corporate_token = secrets.token_urlsafe(32)
    device_token = secrets.token_urlsafe(32)
    device_id = uuid4()

    with psycopg.connect(database_url) as conn:
        client_exists = conn.execute(
            "SELECT 1 FROM corporate_clients WHERE id = %s", (client_id,)
        ).fetchone()
        if client_exists:
            raise SystemExit("Demo client already exists; use a fresh test database.")

        user_id = uuid4()
        conn.execute(
            "INSERT INTO corporate_clients (id, label, token_hash) VALUES (%s, %s, %s)",
            (client_id, "Демонстраційний портал", token_hash(corporate_token)),
        )
        conn.execute(
            """
            INSERT INTO user_profiles (id, client_id, external_user_id, display_name)
            VALUES (%s, %s, %s, %s)
            """,
            (user_id, client_id, external_user_id, "Тестовий співробітник"),
        )
        conn.execute(
            "INSERT INTO devices (id, user_id, label, token_hash) VALUES (%s, %s, %s, %s)",
            (device_id, user_id, "Тестовий телефон", token_hash(device_token)),
        )

    print("Demo credentials. Save privately; the database stores only hashes.")
    print(f"Client ID: {client_id}")
    print(f"Expected user ID: {external_user_id}")
    print(f"Device ID: {device_id}")
    print(f"Corporate bearer: {corporate_token}")
    print(f"Mobile bearer: {device_token}")


if __name__ == "__main__":
    main()
