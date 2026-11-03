"""Shared request dependencies for all API routers."""

import os

from app.errors import ApiError
from app.store import PostgresStore


def get_store() -> PostgresStore:
    database_url = os.environ.get("BACKEND_DATABASE_URL")
    if not database_url:
        raise ApiError(503, "database_not_configured", "Service unavailable", "Database is not configured.")
    return PostgresStore(database_url)
