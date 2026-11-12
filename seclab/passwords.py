"""Storing passwords safely: salted, slow, memory-hard hashing with scrypt (in Python's standard library).

Stored format:  scrypt$N$r$p$salt_hex$hash_hex   (the cost settings travel with every hash, so they can be
raised later: old hashes keep verifying, and needs_rehash() tells you which ones to upgrade at next login).
"""

import hashlib
import hmac
import secrets
import unicodedata
from functools import lru_cache

PREFIX = "scrypt"
# Cost settings. N = 2**17 means about 128 MiB of memory and a fraction of a second for every single guess,
# which is OWASP's first recommendation for scrypt (r = 8, p = 1). They are read when a function is called.
N, R, P = 2**17, 8, 1
SALT_BYTES, KEY_BYTES = 16, 32
MAX_PASSWORD_LENGTH = 1024  # far beyond any real password; stops megabyte-sized "passwords" from being processed
# A stored hash is data from a database, so it is not trusted either: its cost settings are capped, otherwise a
# tampered record claiming N = 2**30 could make verification allocate gigabytes.
MAX_MEMORY = 256 * 1024 * 1024
MAX_P = 16

# A short sample of the most common passwords. Real systems check against a large breach list instead.
COMMON_PASSWORDS = frozenset(
    """
    password password1 password123 123456 1234567 12345678 123456789 1234567890 qwerty qwerty123 qwertyuiop
    abc123 letmein welcome admin administrator iloveyou monkey dragon football baseball master sunshine
    princess login passw0rd starwars trustno1 whatever hello freedom shadow superman batman changeme secret
    111111 000000 zaq12wsx 1q2w3e4r asdfghjkl
    """.split()
)


def _encode(password) -> bytes:
    if not isinstance(password, str):
        raise TypeError("password must be text")
    try:
        # NFKC makes visually identical text hash identically (a composed "é" and "e" plus an accent)
        return unicodedata.normalize("NFKC", password).encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("password is not valid text") from None


def _memory(n: int, r: int) -> int:
    return 128 * n * r


def hash_password(password: str, *, n: int | None = None, r: int | None = None, p: int | None = None) -> str:
    n, r, p = n or N, r or R, p or P
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(f"password is longer than {MAX_PASSWORD_LENGTH} characters")
    salt = secrets.token_bytes(SALT_BYTES)  # a fresh random salt per password, so equal passwords get different hashes
    digest = hashlib.scrypt(_encode(password), salt=salt, n=n, r=r, p=p, dklen=KEY_BYTES, maxmem=2 * _memory(n, r))
    return f"{PREFIX}${n}${r}${p}${salt.hex()}${digest.hex()}"


def _parse(stored):
    """Return (n, r, p, salt, digest) for a well-formed stored hash within the allowed limits, otherwise None."""
    try:
        prefix, n, r, p, salt_hex, digest_hex = stored.split("$")
        n, r, p = int(n), int(r), int(p)
        salt, digest = bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
    except (ValueError, TypeError, AttributeError):
        return None
    if prefix != PREFIX or min(n, r, p) < 1 or p > MAX_P or _memory(n, r) > MAX_MEMORY:
        return None
    if n & (n - 1) or len(salt) < 8 or not 16 <= len(digest) <= 64:  # n must be a power of two
        return None
    return n, r, p, salt, digest


def verify_password(password: str, stored: str) -> bool:
    parsed = _parse(stored)
    if parsed is None or not isinstance(password, str) or len(password) > MAX_PASSWORD_LENGTH:
        return False
    n, r, p, salt, expected = parsed
    try:
        digest = hashlib.scrypt(
            _encode(password), salt=salt, n=n, r=r, p=p, dklen=len(expected), maxmem=2 * _memory(n, r)
        )
    except ValueError:
        return False
    return hmac.compare_digest(digest, expected)  # constant-time comparison: no timing side channel


def needs_rehash(stored: str, *, n: int | None = None, r: int | None = None, p: int | None = None) -> bool:
    """True when a stored hash is malformed or was made with weaker settings than the current ones.
    Call it after a successful login and, if True, store hash_password(password) instead."""
    parsed = _parse(stored)
    if parsed is None:
        return True
    stored_n, stored_r, stored_p = parsed[:3]
    return stored_n < (n or N) or stored_r < (r or R) or stored_p < (p or P)


@lru_cache(maxsize=4)
def _dummy_hash(n: int, r: int, p: int) -> str:
    return hash_password("this is not anybody's password", n=n, r=r, p=p)


def burn_time(password: str) -> None:
    """Do the work of one real verification. Used when the account does not exist, so that "no such user"
    takes as long to answer as "wrong password" and cannot be told apart by timing."""
    verify_password(password, _dummy_hash(N, R, P))


def password_problems(password: str, common=COMMON_PASSWORDS) -> list[str]:
    """Simple policy based on length rather than on forced symbols, which is current guidance."""
    problems = []
    if len(password) < 10:
        problems.append("use at least 10 characters")
    if len(password) > MAX_PASSWORD_LENGTH:
        problems.append(f"use at most {MAX_PASSWORD_LENGTH} characters")
    if len(set(password)) < 5:
        problems.append("use more different characters")
    if common and password.lower() in common:
        problems.append("this is a very common password")
    return problems
