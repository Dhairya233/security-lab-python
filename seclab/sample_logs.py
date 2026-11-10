"""Generates a fake sshd log with a known attack story hidden inside normal traffic. Uses only the
reserved documentation address ranges (RFC 5737), so no real hosts are involved."""

import random
from datetime import datetime, timedelta

NORMAL_USERS = ["alice", "bob", "carol", "dave"]
GUESSES = ["root", "admin", "test", "oracle", "ubuntu", "postgres", "guest", "pi"]


def _line(rng, t, ok, user, ip):
    if ok:
        verb = "Accepted password for"
    elif user in NORMAL_USERS:
        verb = "Failed password for"
    else:
        verb = "Failed password for invalid user"
    # syslog pads the day with a space ("Mar  3"). strftime's %e does that on Linux but is not available on Windows.
    stamp = f"{t:%b} {t.day:2d} {t:%H:%M:%S}"
    return (
        f"{stamp} web01 sshd[{rng.randint(1000, 9999)}]: {verb} {user} from {ip} port {rng.randint(20000, 60000)} ssh2"
    )


def generate(seed: int = 1, start: datetime = datetime(2026, 3, 3, 9, 0, 0)) -> list[str]:
    rng = random.Random(seed)  # nosec B311 - reproducible fake data, not security
    rows = []  # (time, ok, user, ip)
    for _ in range(60):  # normal life: staff log in, sometimes mistype once
        t = start + timedelta(minutes=rng.randrange(0, 480))
        user = rng.choice(NORMAL_USERS)
        ip = f"198.51.100.{NORMAL_USERS.index(user) + 10}"
        if rng.random() < 0.15:
            rows.append((t - timedelta(seconds=8), False, user, ip))
        rows.append((t, True, user, ip))
    t0 = start + timedelta(hours=2)  # attacker 1: brute force on root, then it works
    for k in range(12):
        rows.append((t0 + timedelta(seconds=3 * k), False, "root", "203.0.113.50"))
    rows.append((t0 + timedelta(seconds=40), True, "root", "203.0.113.50"))
    t1 = start + timedelta(hours=5)  # attacker 2: password spraying, never gets in
    for k, user in enumerate(GUESSES):
        rows.append((t1 + timedelta(seconds=40 * k), False, user, "203.0.113.77"))
    rows.sort()
    return [_line(rng, t, ok, u, ip) for t, ok, u, ip in rows]
