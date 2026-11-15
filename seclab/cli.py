"""Command line for the three tools:  python -m seclab.cli {logs,passwords,sqli} ..."""

import argparse
import sys
import time
from datetime import datetime, timedelta

from . import passwords
from .authlog import Thresholds, analyse, parse, report, to_json
from .sample_logs import generate
from .sqli_demo import run_attacks


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m seclab.cli", description="Three small defensive-security tools.")
    sub = p.add_subparsers(dest="command", required=True)

    logs = sub.add_parser("logs", help="scan an sshd-style auth log for brute force, spraying and likely compromise")
    logs.add_argument("logfile", nargs="?", help="log file, or - for standard input; omit for a built-in sample")
    logs.add_argument("--year", type=int, default=datetime.now().year, help="year of the first line (syslog has none)")
    logs.add_argument("--failures", type=int, default=5, help="failures that make a brute-force burst or a compromise")
    logs.add_argument("--window", type=int, default=60, help="brute-force window in seconds")
    logs.add_argument("--users", type=int, default=5, help="different usernames that make password spraying")
    logs.add_argument("--json", action="store_true", help="print machine-readable JSON")
    logs.add_argument("--fail", action="store_true", help="exit with status 1 when something suspicious is found")

    sub.add_parser("passwords", help="show salted scrypt hashing, verification and rehashing")
    sub.add_parser("sqli", help="run five SQL injection attacks against a vulnerable and a safe login")
    return p


def run_logs(args) -> int:
    try:
        thresholds = Thresholds(
            brute_failures=args.failures,
            brute_window=timedelta(seconds=args.window),
            spray_users=args.users,
            compromise_failures=args.failures,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        if args.logfile is None:
            events = parse(generate(), 2026)
        elif args.logfile == "-":
            events = parse(sys.stdin, args.year)
        else:
            with open(args.logfile, encoding="utf-8", errors="replace") as f:
                events = parse(f, args.year)
    except OSError as exc:
        print(f"error: cannot read the log: {exc.strerror or exc}", file=sys.stderr)
        return 2
    findings = analyse(events, thresholds)
    if args.json:
        print(to_json(findings, len(events)))
    else:
        print(f"{len(events)} login events parsed")
        if not events and args.logfile:
            print("warning: no sshd 'Failed/Accepted' lines were recognised; check the log format and --year")
        print(report(findings))
    return 1 if findings and args.fail else 0


def run_passwords() -> int:
    password = "correct horse battery staple"  # nosec B105 - a public demo value
    start = time.perf_counter()
    stored = passwords.hash_password(password)
    cost_ms = (time.perf_counter() - start) * 1000
    algo, n, r, p, salt, digest = stored.split("$")
    mebibytes = passwords.N * passwords.R * 128 // 2**20
    print(f'hash_password("{password}")')
    print(f"  {algo}${n}${r}${p}${salt[:12]}...${digest[:12]}...")
    print(f"  one hash takes {cost_ms:.0f} ms and about {mebibytes} MiB: the price of every single guess")
    print(f"same password hashed again -> different hash: {passwords.hash_password(password) != stored} (random salt)")
    print(f"verify the right password: {passwords.verify_password(password, stored)}")
    print(f"verify a wrong password:   {passwords.verify_password('correct horse battery stable', stored)}")
    print(f"verify garbage input:      {passwords.verify_password(password, 'not a hash')} (no crash)")
    tampered = f"{algo}${2**30}${r}${p}${salt}${digest}"
    refused = not passwords.verify_password(password, tampered)
    print(f"hash claiming N=2**30:     refused: {refused} (it would need 1 TiB of memory)")
    weak = passwords.hash_password(password, n=passwords.N // 8)
    still_ok, upgrade = passwords.verify_password(password, weak), passwords.needs_rehash(weak)
    print(f"hash made with N/8:        still verifies: {still_ok}; needs rehash: {upgrade}")
    print()
    for candidate in ("password123", "short", "aaaaaaaaaaaa", "correct horse battery staple"):
        problems = passwords.password_problems(candidate)
        print(f"policy: {candidate!r:34} -> {'OK' if not problems else '; '.join(problems)}")
    return 0


def run_sqli() -> int:
    print("Each attack is tried against a vulnerable login or search and against the safe one (in-memory database).\n")
    for r in run_attacks():
        print(f"{r['attack']}  [{r['kind']}]")
        print(f"  input      {r['payload']}")
        print(f"  vulnerable {r['vulnerable']}")
        print(f"  safe       {r['safe']}\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "logs":
        return run_logs(args)
    return run_passwords() if args.command == "passwords" else run_sqli()


if __name__ == "__main__":
    raise SystemExit(main())
