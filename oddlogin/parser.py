"""Turn OpenSSH log lines into login events."""
import re
from dataclasses import dataclass
from datetime import datetime, timedelta

LOGIN_LINE = re.compile(
    r"^(?:(?P<iso>\d{4}-\d\d-\d\dT\S+)|(?P<old>\w{3}\s+\d{1,2} \d\d:\d\d:\d\d)) "
    r"\S+ sshd(?:-session)?\[\d+\]: "
    r"(?P<result>Accepted|Failed) \S+ for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port \d+"
)


@dataclass(frozen=True)
class LoginEvent:
    time: datetime
    user: str
    ip: str
    ok: bool


def parse_line(line, year):
    """Return a LoginEvent, or None if the line is not a login attempt.

    Newer systems log full ISO timestamps. Older ones write "Dec 24 08:15:01"
    with no year, so the caller has to say which year it is.
    """
    match = LOGIN_LINE.match(line)
    if not match:
        return None
    if match["iso"]:
        time = datetime.fromisoformat(match["iso"].replace("Z", "+00:00")).replace(tzinfo=None)
    else:
        time = datetime.strptime(f"{year} {match['old']}", "%Y %b %d %H:%M:%S")
    return LoginEvent(time, match["user"], match["ip"], match["result"] == "Accepted")


def read_events(lines, year):
    """Yield events one at a time, so the log never has to fit in memory."""
    last = None
    for line in lines:
        event = parse_line(line, year)
        if event and last and event.time < last - timedelta(days=180):
            year += 1  # December just turned into January
            event = parse_line(line, year)
        if event:
            last = event.time
            yield event
