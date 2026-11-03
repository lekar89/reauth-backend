"""Password hashing for locally provisioned administrator accounts."""

import hashlib
import hmac
import secrets


SCRYPT_COST = 2**14


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_COST, r=8, p=1)
    return f"scrypt${SCRYPT_COST}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, cost, salt, digest = stored.split("$")
        if algorithm != "scrypt" or int(cost) != SCRYPT_COST:
            return False
        candidate = hashlib.scrypt(
            password.encode(), salt=bytes.fromhex(salt), n=SCRYPT_COST, r=8, p=1
        )
        return hmac.compare_digest(candidate, bytes.fromhex(digest))
    except (ValueError, TypeError):
        return False
