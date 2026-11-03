"""Small, consistent API error type and HTTP representation."""

from dataclasses import dataclass

from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse


@dataclass
class ApiError(Exception):
    status: int
    code: str
    title: str
    detail: str


def problem_response(status: int, code: str, title: str, detail: str) -> JSONResponse:
    """Return the public error format without internal implementation details."""
    return JSONResponse(
        status_code=status,
        media_type="application/problem+json",
        content={
            "type": f"urn:reauth:problem:{code.replace('_', '-')}",
            "title": title,
            "status": status,
            "detail": detail,
            "code": code,
        },
        headers={"Cache-Control": "no-store"},
    )


async def api_error_handler(request: Request, error: ApiError) -> JSONResponse:
    return problem_response(error.status, error.code, error.title, error.detail)


async def validation_error_handler(
    request: Request, error: RequestValidationError
) -> JSONResponse:
    return problem_response(422, "invalid_request", "Invalid request", "Check the request fields.")
