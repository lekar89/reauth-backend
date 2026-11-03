"""Remove expired attempt photos; schedule this command at least daily."""

import os

import psycopg


def main() -> None:
    database_url = os.environ.get("BACKEND_DATABASE_URL")
    if not database_url:
        raise SystemExit("Set BACKEND_DATABASE_URL first")
    with psycopg.connect(database_url) as conn:
        deleted = conn.execute(
            "DELETE FROM verification_photos WHERE expires_at <= now()"
        ).rowcount
    print(f"Deleted {deleted} expired photos")


if __name__ == "__main__":
    main()
