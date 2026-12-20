"""A tiny, local-only demonstration of SQL injection and its fix, using an in-memory database.

Every *_vulnerable function builds SQL by gluing strings together (never do this).
Every *_safe function sends the query and the values separately (parameterised queries).
Nothing here touches a real system: the database lives in memory and is thrown away.
"""

import sqlite3
from functools import lru_cache

from .passwords import burn_time, hash_password, verify_password

# name, kind of function that receives the input, and the attacker's input
ATTACKS = [
    ("Always-true condition", "login", "nobody' OR '1'='1"),
    ("Comment out the rest of the query", "login", "admin'--"),
    ("UNION: read the password hashes", "search", "zzz' UNION SELECT pw_hash, is_admin FROM users --"),
    ("Wildcard: list everyone", "search", "%"),
    ("Stacked query: DROP TABLE", "login", "x'; DROP TABLE users; --"),
]


@lru_cache(maxsize=2)
def _seed_hashes(cost: int) -> tuple[str, str]:
    """Hashing is deliberately slow, so the two demo passwords are hashed once and reused by every fresh database."""
    return hash_password("correct horse battery"), hash_password("a very long admin passphrase")


def make_db() -> sqlite3.Connection:
    from . import passwords

    alice, admin = _seed_hashes(passwords.N)
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE users (name TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, is_admin INTEGER NOT NULL)")
    con.execute("INSERT INTO users VALUES ('alice', ?, 0)", (alice,))
    con.execute("INSERT INTO users VALUES ('admin', ?, 1)", (admin,))
    return con


def login_vulnerable(con, name: str, password: str) -> bool:
    # The input becomes part of the SQL text, so a quote can end the string and add new SQL.
    # Only the name is checked here, because the point is to show the injection itself.
    query = f"SELECT name FROM users WHERE name = '{name}'"  # nosec B608 - intentionally vulnerable demo
    return con.execute(query).fetchone() is not None


def login_safe(con, name: str, password: str) -> bool:
    row = con.execute("SELECT pw_hash FROM users WHERE name = ?", (name,)).fetchone()
    if row is None:
        burn_time(password)  # an unknown name must not answer faster than a wrong password
        return False
    return verify_password(password, row[0])


def search_vulnerable(con, term: str) -> list[tuple]:
    query = f"SELECT name, is_admin FROM users WHERE name LIKE '%{term}%'"  # nosec B608 - intentionally vulnerable
    return con.execute(query).fetchall()


def search_safe(con, term: str) -> list[tuple]:
    # Parameters stop SQL injection; the LIKE wildcards % and _ still need escaping to be matched literally.
    escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return con.execute("SELECT name, is_admin FROM users WHERE name LIKE ? ESCAPE '\\'", (f"%{escaped}%",)).fetchall()


def run_attacks() -> list[dict]:
    """Try every attack against the vulnerable and the safe version, each on a fresh database."""
    results = []
    for title, kind, payload in ATTACKS:
        outcome = {"attack": title, "kind": kind, "payload": payload}
        for version, login, search in (
            ("vulnerable", login_vulnerable, search_vulnerable),
            ("safe", login_safe, search_safe),
        ):
            con = make_db()
            try:
                if kind == "login":
                    outcome[version] = "LOGGED IN without a password" if login(con, payload, "x") else "rejected"
                else:
                    rows = search(con, payload)
                    names = {r[0] for r in rows}
                    leaked = [x for x in names if x.startswith("scrypt$")]
                    if leaked:
                        outcome[version] = f"LEAKED {len(leaked)} password hashes"
                    else:
                        outcome[version] = f"returned {len(rows)} users" if rows else "returned nothing"
            except (sqlite3.Error, sqlite3.Warning) as exc:
                # the query itself broke: also a failure, and it can reveal internals. Python 3.10 reports a refused
                # second statement as sqlite3.Warning, while 3.11 and later raise sqlite3.ProgrammingError.
                outcome[version] = f"crashed ({type(exc).__name__})"
            outcome[f"{version}_users_left"] = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        results.append(outcome)
    return results
