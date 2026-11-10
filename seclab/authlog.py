"""Detect suspicious sign-in activity in SSH-style authentication logs.

Detectors
  brute_force : one IP fails at least N times within a short window (guessing passwords for a few accounts)
  spraying    : one IP fails against many different usernames (guessing one common password across accounts)
  compromise  : a successful login from an IP that was failing a moment earlier (the guesses may have worked)

The log is treated as untrusted input: an attacker controls the username that sshd writes into it, so
control characters are neutralised on the way in and again on the way out.
"""

import bisect
import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

# Month names are matched from this table instead of strptime("%b"), which depends on the computer's locale.
MONTHS = {
    name: i
    for i, name in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)
}
LINE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) \S+ sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?P<method>password|publickey|keyboard-interactive/pam) "
    r"for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
MAX_USER_LENGTH = 64
SEVERITY_ORDER = {"critical": 0, "high": 1}


@dataclass(frozen=True)
class Event:
    time: datetime
    ok: bool
    user: str
    ip: str
    method: str = "password"


@dataclass(frozen=True)
class Finding:
    kind: str
    ip: str
    first: datetime
    last: datetime
    detail: str
    severity: str


@dataclass(frozen=True)
class Thresholds:
    """The tunable rules. The defaults are reasonable for a small server; real traffic needs tuning."""

    brute_failures: int = 5
    brute_window: timedelta = timedelta(seconds=60)
    spray_users: int = 5
    spray_window: timedelta = timedelta(minutes=10)
    compromise_failures: int = 5
    compromise_lookback: timedelta = timedelta(minutes=10)

    def __post_init__(self):
        for name in ("brute_failures", "spray_users", "compromise_failures"):
            if not isinstance(getattr(self, name), int) or getattr(self, name) < 1:
                raise ValueError(f"{name} must be a whole number of at least 1")
        for name in ("brute_window", "spray_window", "compromise_lookback"):
            if getattr(self, name) <= timedelta(0):
                raise ValueError(f"{name} must be longer than zero")


def clean(text: str) -> str:
    """Replace control characters (terminal escape codes, line breaks, ...) so log data cannot rewrite the screen."""
    return CONTROL.sub("?", text)


def _timestamp(year: int, month: int, day: int, clock: str) -> datetime | None:
    hour, minute, second = (int(x) for x in clock.split(":"))
    try:
        return datetime(year, month, day, hour, minute, second)
    except ValueError:  # an impossible date or time such as Feb 30 or 25:00:00
        return None


def parse(lines, year: int) -> list[Event]:
    """Syslog lines have no year, so the caller supplies the year of the first line. When the dates jump
    backwards by months (December to January) the year is advanced, so a log that spans New Year stays in
    order. Unrecognised lines are skipped, never fatal."""
    events: list[Event] = []
    previous = None
    for line in lines:
        m = LINE.match(line.strip())
        month = MONTHS.get(m["mon"]) if m else None
        if not m or month is None:
            continue
        t = _timestamp(year, month, int(m["day"]), m["clock"])
        if t is None:
            continue
        if previous is not None and previous - t > timedelta(days=180):  # December -> January
            candidate = _timestamp(year + 1, month, int(m["day"]), m["clock"])
            if candidate is None:
                continue
            year, t = year + 1, candidate
        previous = t
        events.append(Event(t, m["result"] == "Accepted", clean(m["user"])[:MAX_USER_LENGTH], m["ip"], m["method"]))
    return sorted(events, key=lambda e: e.time)


def _failures_by_ip(events):
    out = defaultdict(list)
    for e in sorted(events, key=lambda e: e.time):
        if not e.ok:
            out[e.ip].append(e)
    return out


def brute_force(events, threshold=5, window=timedelta(seconds=60)) -> list[Finding]:
    """One finding per burst. A burst starts when `threshold` failures fall inside `window` and lasts while
    the next failure follows the previous one within `window`; the finding reports the whole burst."""
    findings = []

    def finish(ip, burst):
        first, last, count = burst
        seconds = int((last - first).total_seconds())
        findings.append(Finding("brute_force", ip, first, last, f"{count} failed logins in {seconds}s", "high"))

    for ip, fails in _failures_by_ip(events).items():
        recent: deque[Event] = deque()
        burst = None  # [first time, last time, number of failures]
        for e in fails:
            recent.append(e)
            while e.time - recent[0].time > window:
                recent.popleft()
            if burst and e.time - burst[1] <= window:
                burst[1] = e.time
                burst[2] += 1
                continue
            if burst:
                finish(ip, burst)
                burst = None
            if len(recent) >= threshold:
                burst = [recent[0].time, e.time, len(recent)]
        if burst:
            finish(ip, burst)
    return findings


def spraying(events, min_users=5, window=timedelta(minutes=10)) -> list[Finding]:
    """At most one finding per IP: the first window in which it tried `min_users` different usernames."""
    findings = []
    for ip, fails in _failures_by_ip(events).items():
        i = 0
        for j, e in enumerate(fails):
            while e.time - fails[i].time > window:
                i += 1
            users = {x.user for x in fails[i : j + 1]}
            if len(users) >= min_users:
                detail = f"{len(users)} different usernames tried"
                findings.append(Finding("spraying", ip, fails[i].time, e.time, detail, "high"))
                break
    return findings


def compromise(events, min_failures=5, lookback=timedelta(minutes=10)) -> list[Finding]:
    findings = []
    fail_times = {ip: [f.time for f in fs] for ip, fs in _failures_by_ip(events).items()}
    for e in sorted(events, key=lambda e: e.time):
        times = fail_times.get(e.ip)
        if not e.ok or not times:
            continue
        lo = bisect.bisect_left(times, e.time - lookback)  # failures in [e.time - lookback, e.time]
        hi = bisect.bisect_right(times, e.time)
        if hi - lo >= min_failures:
            detail = f"login as '{e.user}' succeeded after {hi - lo} failures from the same IP"
            findings.append(Finding("compromise", e.ip, times[lo], e.time, detail, "critical"))
    return findings


def analyse(events, thresholds: Thresholds | None = None) -> list[Finding]:
    t = thresholds or Thresholds()
    found = (
        brute_force(events, t.brute_failures, t.brute_window)
        + spraying(events, t.spray_users, t.spray_window)
        + compromise(events, t.compromise_failures, t.compromise_lookback)
    )
    return sorted(found, key=lambda f: (SEVERITY_ORDER[f.severity], f.first, f.kind, f.ip))


def report(findings: list[Finding]) -> str:
    if not findings:
        return "No suspicious activity found."
    lines = [f"{len(findings)} finding(s)"]
    for f in findings:
        when = f"{f.first:%b %d %H:%M:%S} - {f.last:%H:%M:%S}"
        lines.append(f"[{f.severity.upper():8}] {f.kind:11} {clean(f.ip):15} {when}  {clean(f.detail)}")
    return "\n".join(lines)


def to_json(findings: list[Finding], events_parsed: int) -> str:
    return json.dumps(
        {
            "events_parsed": events_parsed,
            "findings": [
                {
                    "severity": f.severity,
                    "kind": f.kind,
                    "ip": f.ip,
                    "first": f.first.isoformat(),
                    "last": f.last.isoformat(),
                    "detail": clean(f.detail),
                }
                for f in findings
            ],
        },
        indent=2,
    )
