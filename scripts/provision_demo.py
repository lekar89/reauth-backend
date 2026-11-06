"""Create the three corporate-demo employees and their test devices.

This script is for a local test database. It is not an administrator API.
"""

import os
import secrets
from uuid import uuid4

import psycopg

from app.store import token_hash


DEMO_USERS = (
    ("employee-1", "Коваленко Олена Миколаївна"),
    ("employee-2", "Мельник Іван Петрович"),
    ("employee-3", "Шевченко Наталія Василівна"),
)


def main() -> None:
    database_url = os.environ.get("BACKEND_DATABASE_URL")
    if not database_url:
        raise SystemExit("Set BACKEND_DATABASE_URL before provisioning demo data.")

    client_id = "demo-portal"
    corporate_token = secrets.token_urlsafe(32)
    devices = []

    with psycopg.connect(database_url) as conn:
        client_exists = conn.execute(
            "SELECT 1 FROM corporate_clients WHERE id = %s", (client_id,)
        ).fetchone()
        if client_exists:
            raise SystemExit("Demo client already exists; use a fresh test database.")

        conn.execute(
            "INSERT INTO corporate_clients (id, label, token_hash) VALUES (%s, %s, %s)",
            (client_id, "Демонстраційний портал", token_hash(corporate_token)),
        )
        for external_user_id, display_name in DEMO_USERS:
            user_id = uuid4()
            device_id = uuid4()
            device_token = secrets.token_urlsafe(32)
            conn.execute(
                """
                INSERT INTO user_profiles (id, client_id, external_user_id, display_name)
                VALUES (%s, %s, %s, %s)
                """,
                (user_id, client_id, external_user_id, display_name),
            )
            conn.execute(
                "INSERT INTO devices (id, user_id, label, token_hash) VALUES (%s, %s, %s, %s)",
                (device_id, user_id, "Тестовий телефон", token_hash(device_token)),
            )
            devices.append((external_user_id, device_id, device_token))

    print("Demo credentials. Save privately; the database stores only hashes.")
    print(f"Client ID: {client_id}")
    print(f"Corporate bearer: {corporate_token}")
    for external_user_id, device_id, device_token in devices:
        print(f"Expected user ID: {external_user_id}")
        print(f"Device ID: {device_id}")
        print(f"Mobile bearer: {device_token}")
    print("Upload a separate face reference and configure an action for each user before positive verification.")


if __name__ == "__main__":
    main()
