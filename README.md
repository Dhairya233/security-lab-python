# seclab: defensive security basics

[![CI](https://github.com/Dhairya233/security-lab-python/actions/workflows/ci.yml/badge.svg)](https://github.com/Dhairya233/security-lab-python/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Dhairya233/security-lab-python/actions/workflows/codeql.yml/badge.svg)](https://github.com/Dhairya233/security-lab-python/actions/workflows/codeql.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org)
[![Dependencies](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

I wrote three small tools that show how attacks look and how to stop them, using only the Python standard library:

1. **Auth log analyser:** finds brute-force bursts, password spraying and probable account takeovers in SSH logs.
2. **Safe password storage:** salted, memory-hard scrypt hashing with an upgrade path, constant-time checks and tamper-proof limits.
3. **SQL injection lab:** five real attack strings against a deliberately vulnerable login and search, and the parameterised fix that stops all of them.

Everything runs locally on made-up data: an in-memory database and a generated log. Nothing here touches a real system. I built these tools to learn how attacks work from the defender's side, and to practise writing tools that stay safe when their own input is hostile.

<p align="center">
  <img src="docs/demo-logs-passwords.svg" alt="Terminal recording: the log analyser finds a brute force, a compromise and a spraying attack; then password hashing and verification" width="880">
</p>

<p align="center"><sub>Recorded from the real commands by <code>python scripts/record_demo.py</code>.</sub></p>

<p align="center">
  <a href="docs/walkthrough.mp4"><img src="docs/video-thumbnail.png" alt="Video walkthrough: click to play" width="640"></a>
  <br><sub>Click to play my one-minute video walkthrough (with music and sound effects).</sub>
</p>


## Contents

- [Quick start](#quick-start)
- [1. Auth log analyser](#1-auth-log-analyser)
- [2. Password storage](#2-password-storage)
- [3. SQL injection lab](#3-sql-injection-lab)
- [Security of the tools themselves](#security-of-the-tools-themselves)
- [Testing](#testing)
- [Project structure](#project-structure)
- [Limitations](#limitations)

## Quick start

Python 3.10 or newer, no installation needed.

```bash
python -m seclab.cli logs                       # analyse a generated sample log
python -m seclab.cli logs /var/log/auth.log --year 2026
python -m seclab.cli passwords                  # hashing demo
python -m seclab.cli sqli                       # the five attacks, vulnerable versus safe
```

## 1. Auth log analyser

[`seclab/authlog.py`](seclab/authlog.py) reads `sshd` lines such as `Failed password for invalid user admin from 203.0.113.5 port 5432 ssh2`.

| Detector | Severity | What it means | Default rule |
| --- | --- | --- | --- |
| `compromise` | critical | A login **succeeded** from an address that was failing a moment ago, so the guesses may have worked | 5 or more failures in the 10 minutes before a success from the same IP |
| `brute_force` | high | One address hammering a few accounts | 5 failures within 60 seconds (one finding per burst, with its true size) |
| `spraying` | high | One address trying many different usernames, the "one password, many accounts" pattern that avoids lockouts | 5 different usernames within 10 minutes |

```bash
python -m seclab.cli logs auth.log --year 2026 --failures 10 --window 120 --users 8   # tune the rules
python -m seclab.cli logs auth.log --json                                             # for other tools
python -m seclab.cli logs auth.log --fail || echo "alert!"                            # exit status 1 when anything is found
cat auth.log | python -m seclab.cli logs -                                            # standard input
```

Details that matter in practice:

- **Syslog has no year.** The year you give applies to the first line, and it is advanced automatically when the log crosses New Year, so a December-to-January attack is still one attack.
- **Month names are matched from a table**, not through the computer's locale, so the tool behaves the same everywhere (and the sample generator works on Windows).
- **Key logins count too** (`Accepted publickey`, `keyboard-interactive/pam`), not just passwords.
- **The log is untrusted input.** The attacker chooses the username sshd writes into it, so control characters are neutralised: a username like `\x1b[2J` cannot clear or rewrite your terminal when you read the report.
- It stays fast on big logs: finding "failures before this success" is a binary search, not a rescan (60,000 events are analysed in well under a second).

## 2. Password storage

[`seclab/passwords.py`](seclab/passwords.py) stores `scrypt$N$r$p$salt$hash`.

| Idea | What the code does |
| --- | --- |
| Never store the password | Only a hash is kept; guessing it means redoing the work for every guess |
| Slow and memory-hard on purpose | scrypt with N = 2^17, r = 8, p = 1: about 128 MiB and a third of a second per guess (OWASP's first recommendation), which makes GPU and ASIC cracking expensive |
| A different salt per password | 16 random bytes, so equal passwords get different hashes and precomputed tables are useless |
| Constant-time comparison | `hmac.compare_digest`, so timing reveals nothing about how many bytes matched |
| Settings are stored with the hash | Cost can be raised later: old hashes keep working and `needs_rehash()` says which to upgrade at next login (tested up to 64 MiB, which needs an explicit memory limit Python does not set by default) |
| Stored data is not trusted either | A tampered record claiming N = 2^30 (1 TiB of memory) is refused instantly instead of exhausting the server |
| Unicode-normalised, length-limited | The same visible text always hashes the same, and a megabyte-long "password" is refused |
| Policy by length, not by symbols | At least 10 characters, some variety, and not in a list of very common passwords |

## 3. SQL injection lab

[`seclab/sqli_demo.py`](seclab/sqli_demo.py) builds each query two ways. `python -m seclab.cli sqli` prints this (every cell is real output):

| Attack | Input | Vulnerable code | Safe code |
| --- | --- | --- | --- |
| Always-true condition | `nobody' OR '1'='1` | **logged in without a password** | rejected |
| Comment out the rest | `admin'--` | **logged in without a password** | rejected |
| UNION | `zzz' UNION SELECT pw_hash, is_admin FROM users --` | **leaked 2 password hashes** | returned nothing |
| Wildcard | `%` | returned every user | returned nothing |
| Stacked query | `x'; DROP TABLE users; --` | crashed (see note) | rejected |

```python
query = f"SELECT name FROM users WHERE name = '{name}'"  # vulnerable: input becomes SQL
con.execute("SELECT pw_hash FROM users WHERE name = ?", (name,))  # safe: input stays data
```

**Why the fix works:** with a parameterised query the SQL text is parsed first and the value is sent separately, so no input, however clever, can become SQL. Wildcards (`%`, `_`) are not SQL injection but still need escaping in `LIKE`, which `search_safe` does.

*Note on the last row:* Python's `sqlite3` driver refuses to run two statements in one call, which saved the vulnerable code here. Many other database drivers do not, and `executescript` does not either, so never rely on that.

The safe login also answers unknown users as slowly as wrong passwords (it burns one dummy verification), so response time does not reveal which usernames exist.

## Security of the tools themselves

Security tools are attacked too, so I test my tools against hostile input:

| Risk | Defence | Test |
| --- | --- | --- |
| Terminal escape codes in log usernames | Control characters replaced on the way in and out | `test_a_hostile_username_cannot_inject_control_characters`, `test_report_cannot_be_used_to_inject_terminal_codes` |
| Log lines that are junk, huge or malformed | Skipped, never fatal; fuzzed with thousands of random lines | `test_parse_never_crashes_on_random_garbage` |
| Wrong dates (Feb 30, New Year, leap days, locale) | Explicit date handling | `test_a_log_that_spans_new_year_stays_in_order`, `test_leap_day_is_valid_only_in_leap_years`, `test_month_names_do_not_depend_on_the_locale` |
| A tampered stored hash exhausting memory | Cost limits checked before any hashing | `test_a_tampered_hash_cannot_make_verification_allocate_huge_memory` |
| Garbage where a hash should be | Verification returns `False`, never raises | `test_verify_survives_garbage_input` |
| Username enumeration through timing | A dummy verification for unknown users | `test_unknown_users_take_as_long_to_reject_as_wrong_passwords` |
| SQL injection | Parameterised queries and escaped `LIKE` | `test_every_attack_works_on_the_vulnerable_code_and_fails_on_the_safe_code` |
| Dependencies and code patterns | `bandit`, `pip-audit` and CodeQL in CI. The two intentionally vulnerable queries are marked and explained | [CI workflow](.github/workflows/ci.yml) |

<p align="center">
  <img src="docs/demo-sqli-tests.svg" alt="Terminal recording: the SQL injection attacks and the test run" width="880">
</p>

## Testing

```bash
pip install -r requirements.txt
python -m pytest --cov            # 57 tests, 99% coverage (CI requires 95%)
ruff check . && ruff format --check .
bandit -r seclab
pip-audit -r requirements.txt
```

The slow production scrypt settings are used by one test marked `real_cost` (it checks the OWASP parameters); every other test runs with a cheap setting so the whole suite takes about two seconds.

Notable tests: a log crossing New Year, one 40-failure burst reported once as "40 failed logins in 39s", a binary-search boundary check at exactly 10 minutes, a 60,000-event performance test, and `test_a_slow_distributed_attack_is_not_detected`, which keeps the limitation below honest.

## Project structure

```
seclab/
  authlog.py      parser, three detectors, thresholds, text and JSON reports
  passwords.py    scrypt hashing, verification, rehash check, password policy
  sqli_demo.py    vulnerable and safe login and search, the attack catalogue
  sample_logs.py  generates a reproducible log with planted attacks
  cli.py          logs, passwords and sqli commands
tests/            57 tests (conftest.py makes hashing cheap except where marked)
scripts/record_demo.py   regenerates the two recordings in docs/
```

## Limitations

- Fixed-threshold rules catch noisy attacks, not slow or distributed ones: an attacker using 200 addresses once every two minutes is invisible (there is a test that says so). Real systems add rate limiting, geo and reputation data, and anomaly detection.
- Only `sshd` text logs are parsed. Failed `none` attempts, `Invalid user` lines without a password attempt, and other services are not covered.
- scrypt is a good choice; Argon2id is the other current recommendation but is not in the standard library.
- The SQL lab uses SQLite; other databases differ in details such as stacked queries.

## Development timeline

| Date | Milestone |
| --- | --- |
| 10 Nov 2026 | Auth log analyser |
| 12 Nov 2026 | Password storage and the SQL injection lab |
| 15 Nov 2026 | Command line, tests, documentation and CI |

## License

[MIT](LICENSE)
