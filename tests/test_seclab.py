import hmac
import json
import random
import statistics
import time
from datetime import datetime, timedelta

import pytest

from seclab import cli, passwords
from seclab.authlog import (
    Event,
    Thresholds,
    analyse,
    brute_force,
    clean,
    compromise,
    parse,
    report,
    spraying,
    to_json,
)
from seclab.passwords import hash_password, needs_rehash, password_problems, verify_password
from seclab.sample_logs import generate
from seclab.sqli_demo import (
    ATTACKS,
    login_safe,
    login_vulnerable,
    make_db,
    run_attacks,
    search_safe,
    search_vulnerable,
)

T0 = datetime(2026, 3, 3, 10, 0, 0)
IP = "203.0.113.9"


def fail(sec, ip=IP, user="root"):
    return Event(T0 + timedelta(seconds=sec), False, user, ip)


def ok(sec, ip=IP, user="root"):
    return Event(T0 + timedelta(seconds=sec), True, user, ip)


def line(stamp, result="Failed password for", user="bob", ip="203.0.113.5"):
    return f"{stamp} web01 sshd[123]: {result} {user} from {ip} port 5432 ssh2"


# =============================================================================================
# Parsing
# =============================================================================================
def test_parse_reads_failed_and_accepted_lines_and_skips_junk():
    lines = [
        "Mar  3 10:15:01 web01 sshd[123]: Failed password for invalid user admin from 203.0.113.5 port 5432 ssh2",
        "Mar  3 10:15:09 web01 sshd[124]: Accepted password for alice from 198.51.100.7 port 5555 ssh2",
        "Mar  3 10:16:00 web01 CRON[1]: session opened for user root",
        "complete nonsense",
        "Feb 30 10:00:00 web01 sshd[1]: Failed password for bob from 203.0.113.5 port 1 ssh2",  # impossible date
    ]
    events = parse(lines, 2026)
    assert [(e.ok, e.user, e.ip) for e in events] == [(False, "admin", "203.0.113.5"), (True, "alice", "198.51.100.7")]
    assert events[0].time == datetime(2026, 3, 3, 10, 15, 1)


def test_parse_accepts_every_authentication_method():
    lines = [
        line("Mar  3 10:00:00", "Accepted publickey for", "alice"),
        line("Mar  3 10:00:01", "Accepted keyboard-interactive/pam for", "bob"),
        line("Mar  3 10:00:02", "Failed publickey for", "carol"),
        line("Mar  3 10:00:03", "Failed none for", "dave"),  # not a method we track
    ]
    events = parse(lines, 2026)
    assert [(e.user, e.ok, e.method) for e in events] == [
        ("alice", True, "publickey"),
        ("bob", True, "keyboard-interactive/pam"),
        ("carol", False, "publickey"),
    ]


def test_parse_handles_ipv6_and_padded_or_unpadded_days():
    events = parse([line("Mar  3 10:00:00", ip="2001:db8::1"), line("Mar 13 10:00:00"), line("Mar 3 10:00:00")], 2026)
    assert [e.ip for e in events] == ["2001:db8::1", "203.0.113.5", "203.0.113.5"]
    assert [e.time.day for e in events] == [3, 3, 13]


def test_a_log_that_spans_new_year_stays_in_order():
    lines = [
        line("Dec 31 23:59:58", user="root"),
        line("Dec 31 23:59:59", user="root"),
        line("Jan  1 00:00:01", user="root"),
        line("Jan  1 00:00:02", user="root"),
        line("Jan  1 00:00:03", user="root"),
    ]
    events = parse(lines, 2026)
    assert [e.time.year for e in events] == [2026, 2026, 2027, 2027, 2027]
    assert len(brute_force(events)) == 1  # five failures within five seconds, across midnight on New Year
    assert events == sorted(events, key=lambda e: e.time)


def test_leap_day_is_valid_only_in_leap_years():
    assert len(parse([line("Feb 29 10:00:00")], 2028)) == 1
    assert parse([line("Feb 29 10:00:00")], 2026) == []


def test_month_names_do_not_depend_on_the_locale():
    assert parse([line("Foo  3 10:00:00")], 2026) == []  # not a month
    assert parse([line("März  3 10:00:00")], 2026) == []  # other languages are not guessed at
    assert (
        len(
            parse(
                [
                    line(f"{m}  3 10:00:00")
                    for m in ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
                ],
                2026,
            )
        )
        == 12
    )


def test_a_hostile_username_cannot_inject_control_characters():
    evil = "\x1b[2J\x1b[Hroot"
    events = parse([line("Mar  3 10:00:00", user=evil)], 2026)
    assert len(events) == 1  # the attack is still counted
    assert "\x1b" not in events[0].user and events[0].user.endswith("root")
    long_user = parse([line("Mar  3 10:00:00", user="a" * 5000)], 2026)[0].user
    assert len(long_user) == 64


def test_parse_never_crashes_on_random_garbage():
    rng = random.Random(5)
    pieces = [
        "Mar",
        " ",
        "3",
        "10:00:00",
        "sshd[1]:",
        "Failed",
        "password",
        "for",
        "from",
        "port",
        "\x00",
        "é",
        "::",
        "999",
    ]
    lines = ["".join(rng.choice(pieces) for _ in range(rng.randrange(1, 14))) for _ in range(3000)]
    lines += ["", " ", "\n", "x" * 100_000, "\udcff bad bytes"]
    for event in parse(lines, 2026):
        assert isinstance(event.time, datetime)


# =============================================================================================
# Detectors
# =============================================================================================
def test_brute_force_needs_enough_failures_inside_the_window():
    assert len(brute_force([fail(i * 5) for i in range(5)])) == 1  # 5 within 20s
    assert brute_force([fail(i * 5) for i in range(4)]) == []  # only 4
    assert brute_force([fail(i * 30) for i in range(5)]) == []  # 5 failures but spread over two minutes
    assert brute_force([fail(i, ip=f"203.0.113.{i}") for i in range(10)]) == []  # different IPs do not add up


def test_one_long_burst_is_reported_once_with_its_true_size():
    findings = brute_force([fail(i) for i in range(40)])
    assert len(findings) == 1
    assert findings[0].detail == "40 failed logins in 39s"  # not "5": the whole burst
    assert findings[0].first == T0 and findings[0].last == T0 + timedelta(seconds=39)


def test_separate_bursts_are_separate_findings():
    events = [fail(i) for i in range(6)] + [fail(3600 + i) for i in range(7)]
    findings = brute_force(events)
    assert [f.detail.split()[0] for f in findings] == ["6", "7"]


def test_a_slow_trickle_that_keeps_going_is_one_burst_while_each_gap_is_short():
    findings = brute_force([fail(i * 40) for i in range(12)], threshold=2)  # one failure every 40 s for 7 minutes
    assert len(findings) == 1 and findings[0].detail.startswith("12 failed")


def test_brute_force_is_tracked_per_ip_even_when_attacks_interleave():
    events = []
    for i in range(6):
        events += [fail(i, ip="203.0.113.1"), fail(i, ip="203.0.113.2")]
    assert {f.ip for f in brute_force(events)} == {"203.0.113.1", "203.0.113.2"}


def test_detectors_do_not_depend_on_input_order():
    events = [fail(i) for i in range(8)] + [ok(10)]
    shuffled = events[:]
    random.Random(2).shuffle(shuffled)
    assert analyse(shuffled) == analyse(events)


def test_spraying_counts_distinct_usernames():
    users = ["root", "admin", "test", "pi", "guest"]
    assert len(spraying([fail(i * 20, user=u) for i, u in enumerate(users)])) == 1
    assert (
        spraying([fail(i * 20, user="root") for i in range(10)]) == []
    )  # same user: that is brute force, not spraying


def test_spraying_must_happen_inside_the_window():
    users = ["root", "admin", "test", "pi", "guest"]
    assert spraying([fail(i * 300, user=u) for i, u in enumerate(users)]) == []  # one name every 5 minutes: too slow


def test_compromise_flags_success_after_failures_only():
    events = [fail(i) for i in range(6)] + [ok(30)]
    found = compromise(events)
    assert len(found) == 1 and found[0].severity == "critical"
    assert compromise([fail(0), ok(5, user="alice")]) == []  # one typo is normal
    late = [fail(i) for i in range(6)] + [Event(T0 + timedelta(hours=2), True, "root", IP)]
    assert compromise(late) == []  # failures long ago do not count
    assert compromise([fail(i) for i in range(6)] + [ok(30, ip="203.0.113.99")]) == []  # success from another address


def test_compromise_lookback_boundary_is_inclusive():
    base = [fail(0) for _ in range(5)]
    assert len(compromise(base + [ok(600)])) == 1  # the failures are exactly 10 minutes before the login
    assert compromise(base + [ok(601)]) == []  # one second later they have aged out


def test_a_key_login_after_password_failures_is_flagged_too():
    lines = [line(f"Mar  3 10:00:0{i}", user="root") for i in range(6)]
    lines.append(line("Mar  3 10:00:30", "Accepted publickey for", "root"))
    assert any(f.kind == "compromise" for f in analyse(parse(lines, 2026)))


def test_thresholds_can_be_tuned():
    events = [fail(i * 10) for i in range(3)]
    assert analyse(events) == []
    tuned = analyse(events, Thresholds(brute_failures=3))
    assert [f.kind for f in tuned] == ["brute_force"]


def test_threshold_validation():
    for bad in (
        {"brute_failures": 0},
        {"spray_users": -1},
        {"compromise_failures": 1.5},
        {"brute_window": timedelta(0)},
    ):
        with pytest.raises(ValueError):
            Thresholds(**bad)


def test_analyse_handles_empty_and_huge_inputs_quickly():
    assert analyse([]) == []
    rng = random.Random(1)
    events = [
        Event(
            T0 + timedelta(seconds=rng.randrange(86_400)),
            rng.random() < 0.3,
            f"user{rng.randrange(50)}",
            f"203.0.113.{rng.randrange(1, 250)}",
        )
        for _ in range(60_000)
    ]
    started = time.perf_counter()
    analyse(events)
    assert time.perf_counter() - started < 10  # the compromise check uses a binary search, not a scan per login


def test_generated_log_contains_exactly_the_planted_attacks():
    findings = analyse(parse(generate(), 2026))
    kinds = {(f.kind, f.ip) for f in findings}
    assert ("brute_force", "203.0.113.50") in kinds
    assert ("compromise", "203.0.113.50") in kinds
    assert ("spraying", "203.0.113.77") in kinds
    assert all(f.ip.startswith("203.0.113.") for f in findings)  # normal staff are never flagged
    assert findings[0].severity == "critical"  # worst first


def test_generated_log_is_reproducible_and_windows_safe():
    assert generate(seed=3) == generate(seed=3) and generate(seed=3) != generate(seed=4)
    lines = generate()
    assert all(len(parse([ln], 2026)) == 1 for ln in lines)  # every generated line is valid
    assert any(ln.startswith("Mar  3 ") for ln in lines)  # the day is space-padded, as in real syslog (no %e needed)


def test_a_slow_distributed_attack_is_not_detected():
    """A known limit of fixed rules, kept as a test so the README stays honest: 1 try per 2 minutes per address."""
    events = [fail(i * 120, ip=f"203.0.113.{i}", user=f"user{i}") for i in range(200)]
    assert analyse(events) == []


# =============================================================================================
# Reports
# =============================================================================================
def test_report_text():
    assert report([]) == "No suspicious activity found."
    text = report(analyse(parse(generate(), 2026)))
    assert "CRITICAL" in text and "203.0.113.50" in text and "12 failed logins in 33s" in text


def test_report_cannot_be_used_to_inject_terminal_codes():
    events = [fail(i) for i in range(6)] + [ok(30, user="\x1b[31mroot")]
    text = report(compromise(events))
    assert "\x1b" not in text and "\n" not in text.split("\n", 1)[1]
    assert clean("a\nb\x00c\x7f") == "a?b?c?"


def test_json_output_is_valid_and_complete():
    findings = analyse(parse(generate(), 2026))
    data = json.loads(to_json(findings, 90))
    assert data["events_parsed"] == 90 and len(data["findings"]) == len(findings) == 3
    assert {"severity", "kind", "ip", "first", "last", "detail"} == set(data["findings"][0])
    assert datetime.fromisoformat(data["findings"][0]["first"]).year == 2026


# =============================================================================================
# Passwords
# =============================================================================================
def test_hashes_are_salted_and_verify_correctly():
    a, b = hash_password("same password!"), hash_password("same password!")
    assert a != b  # different salts
    assert verify_password("same password!", a) and verify_password("same password!", b)
    assert not verify_password("wrong password", a)
    assert "same password" not in a


@pytest.mark.real_cost
def test_default_settings_meet_current_owasp_guidance():
    stored = hash_password("correct horse battery staple")
    prefix, n, r, p, salt, digest = stored.split("$")
    assert (prefix, int(n), int(r), int(p)) == ("scrypt", 2**17, 8, 1)  # 128 MiB, the OWASP recommendation
    assert len(salt) == 32 and len(digest) == 64  # 16 byte salt, 32 byte key
    assert verify_password("correct horse battery staple", stored)
    assert not needs_rehash(stored)


def test_the_cost_can_really_be_raised_later():
    """Hashes made with weaker settings keep working, are flagged for upgrade, and higher costs are accepted."""
    weak = hash_password("a password", n=2**9)
    assert verify_password("a password", weak) and needs_rehash(weak)
    stronger = hash_password("a password", n=2**16)  # 64 MiB needs a bigger memory limit than Python's default 32 MiB
    assert verify_password("a password", stronger)
    assert not needs_rehash(stronger) and not needs_rehash(hash_password("x"))
    assert needs_rehash(hash_password("x", r=4)) is True  # any weaker component counts
    assert needs_rehash("garbage") and needs_rehash("")  # unusable hashes must be replaced


def test_verify_survives_garbage_input():
    for bad in ["", "plain text", "scrypt$1$2", "md5$1$1$1$00$00", "scrypt$x$y$z$zz$zz", None, 5, b"bytes"]:
        assert verify_password("anything", bad) is False
    good = hash_password("anything")
    assert verify_password(None, good) is False and verify_password(b"anything", good) is False


def test_a_tampered_hash_cannot_make_verification_allocate_huge_memory():
    _, n, r, p, salt, digest = hash_password("x").split("$")
    started = time.perf_counter()
    for tampered in (
        f"scrypt${2**30}${r}${p}${salt}${digest}",  # 128 GiB
        f"scrypt${n}${2**20}${p}${salt}${digest}",
        f"scrypt${n}${r}${10**6}${salt}${digest}",
        f"scrypt${int(n) + 1}${r}${p}${salt}${digest}",  # not a power of two
        f"scrypt$0${r}${p}${salt}${digest}",
        f"scrypt$-8${r}${p}${salt}${digest}",
        f"scrypt${n}${r}${p}$00${digest}",  # a 1 byte salt
        f"scrypt${n}${r}${p}${salt}$00",  # a 1 byte digest
    ):
        assert verify_password("x", tampered) is False, tampered
    assert time.perf_counter() - started < 1


def test_passwords_are_unicode_normalised_and_length_limited():
    composed, decomposed = "caf\u00e9 au lait!", "cafe\u0301 au lait!"
    assert composed != decomposed and verify_password(decomposed, hash_password(composed))
    stored = hash_password("x" * passwords.MAX_PASSWORD_LENGTH)
    assert verify_password("x" * passwords.MAX_PASSWORD_LENGTH, stored)
    with pytest.raises(ValueError, match="longer"):
        hash_password("x" * (passwords.MAX_PASSWORD_LENGTH + 1))
    assert verify_password("x" * (passwords.MAX_PASSWORD_LENGTH + 1), stored) is False
    with pytest.raises(ValueError, match="valid text"):
        hash_password("\ud800 lone surrogate")
    with pytest.raises(TypeError):
        hash_password(b"bytes")  # type: ignore[arg-type]
    assert verify_password("", hash_password("")) is True  # the empty string hashes fine; the policy rejects it


def test_the_comparison_is_constant_time(monkeypatch):
    calls = []
    real = hmac.compare_digest
    monkeypatch.setattr(hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
    assert verify_password("pw", hash_password("pw"))
    assert calls == [1]


def test_password_policy():
    assert password_problems("short") != []
    assert password_problems("aaaaaaaaaaaa") != []
    assert password_problems("correct horse battery staple") == []
    assert "this is a very common password" in password_problems("password123", common={"password123"})
    assert "this is a very common password" in password_problems("Password123")  # the bundled list ignores case
    assert password_problems("Password123", common=set()) == []  # and can be switched off
    assert any("at most" in p for p in password_problems("a1b2c3d4e5" * 200))


# =============================================================================================
# SQL injection demo
# =============================================================================================
def test_injection_beats_the_vulnerable_login_but_not_the_safe_one():
    con = make_db()
    attack = "nobody' OR '1'='1"
    assert login_vulnerable(con, attack, "whatever") is True  # got in without knowing any account
    assert login_safe(con, attack, "whatever") is False
    assert login_safe(con, "alice", "correct horse battery") is True
    assert login_safe(con, "alice", "wrong") is False
    assert login_safe(con, "admin' --", "x") is False


def test_injection_cannot_drop_tables_with_the_safe_query():
    con = make_db()
    login_safe(con, "x'; DROP TABLE users; --", "x")
    assert con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 2


def test_every_attack_works_on_the_vulnerable_code_and_fails_on_the_safe_code():
    results = {r["attack"]: r for r in run_attacks()}
    assert len(results) == len(ATTACKS) == 5
    assert results["Always-true condition"]["vulnerable"].startswith("LOGGED IN")
    assert results["Comment out the rest of the query"]["vulnerable"].startswith("LOGGED IN")
    assert results["UNION: read the password hashes"]["vulnerable"] == "LEAKED 2 password hashes"
    assert results["Wildcard: list everyone"]["vulnerable"] == "returned 2 users"
    assert results["Stacked query: DROP TABLE"]["vulnerable"].startswith("crashed")  # sqlite refuses 2 statements
    for r in results.values():
        assert r["safe"] in ("rejected", "returned nothing"), r  # never logged in, never leaked
        assert r["safe_users_left"] == 2


def test_safe_search_treats_wildcards_and_quotes_as_plain_text():
    con = make_db()
    assert search_safe(con, "ali") == [("alice", 0)]
    assert search_safe(con, "%") == [] and search_safe(con, "_") == []  # not wildcards
    assert search_safe(con, "o'brien") == [] and search_safe(con, "\\") == []
    assert len(search_vulnerable(con, "%")) == 2  # the vulnerable version lets the attacker list everyone


@pytest.mark.parametrize("name", ["", " ", "a" * 10_000, "null\x00byte", "é", "'", '"', ";", "--", "/*", "\\"])
def test_the_safe_login_handles_odd_input_without_errors(name):
    assert login_safe(make_db(), name, "pw") is False


def test_unknown_users_take_as_long_to_reject_as_wrong_passwords(monkeypatch):
    """No timing difference that reveals which user names exist."""
    monkeypatch.setattr(passwords, "N", 2**13)  # a visible cost (about 10 ms) so the comparison is meaningful
    con = make_db()

    def timed(name):
        runs = []
        for _ in range(7):
            start = time.perf_counter()
            login_safe(con, name, "wrong password")
            runs.append(time.perf_counter() - start)
        return statistics.median(runs)

    known, unknown = timed("alice"), timed("nobody-by-this-name")
    assert unknown > known * 0.4, f"unknown user answered in {unknown * 1000:.1f} ms vs {known * 1000:.1f} ms"


# =============================================================================================
# Command line
# =============================================================================================
def test_cli_logs_sample(capsys):
    assert cli.main(["logs"]) == 0
    out = capsys.readouterr().out
    assert "90 login events parsed" in out and "[CRITICAL]" in out and "203.0.113.77" in out


def test_cli_logs_from_file_and_standard_input(tmp_path, capsys, monkeypatch):
    log = tmp_path / "auth.log"
    log.write_text("\n".join(generate()), encoding="utf-8")
    assert cli.main(["logs", str(log), "--year", "2026"]) == 0
    assert "3 finding(s)" in capsys.readouterr().out
    monkeypatch.setattr("sys.stdin", open(log, encoding="utf-8"))  # noqa: SIM115
    assert cli.main(["logs", "-", "--year", "2026"]) == 0
    assert "3 finding(s)" in capsys.readouterr().out


def test_cli_exit_codes_json_and_thresholds(capsys):
    assert cli.main(["logs", "--fail"]) == 1  # findings plus --fail
    capsys.readouterr()
    assert cli.main(["logs", "--fail", "--failures", "50", "--users", "50"]) == 0  # rules loosened: nothing found
    assert "No suspicious activity found." in capsys.readouterr().out
    assert cli.main(["logs", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["findings"]) == 3


def test_cli_reports_problems_instead_of_tracebacks(tmp_path, capsys):
    assert cli.main(["logs", str(tmp_path / "missing.log")]) == 2
    assert "cannot read the log" in capsys.readouterr().err
    assert cli.main(["logs", "--failures", "0"]) == 2
    assert "at least 1" in capsys.readouterr().err
    empty = tmp_path / "other.log"
    empty.write_text("nothing recognisable here\n", encoding="utf-8")
    assert cli.main(["logs", str(empty)]) == 0
    out = capsys.readouterr().out
    assert "0 login events parsed" in out and "no sshd" in out
    with pytest.raises(SystemExit):
        cli.main([])  # a subcommand is required


def test_cli_demos_run_and_say_what_they_show(capsys):
    assert cli.main(["passwords"]) == 0
    out = capsys.readouterr().out
    assert "random salt" in out and "refused" in out and "needs rehash: True" in out
    assert cli.main(["sqli"]) == 0
    out = capsys.readouterr().out
    assert out.count("LOGGED IN") == 2 and "LEAKED 2 password hashes" in out
