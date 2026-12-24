"""Score each login and say why it looks odd."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import timedelta

from .parser import LoginEvent
from .score import RunningStats, bayes, tail_bound
from .window import SlidingWindow

# How often each signal shows up during an attack. These are guesses, not measurements.
GIVEN_ATTACK = {"burst": 0.7, "new_ip": 0.9, "odd_hour": 0.5}
Z_LIMIT = 4
QUIET = timedelta(minutes=10)


@dataclass(frozen=True)
class Alert:
    event: LoginEvent
    score: float
    reasons: tuple


class Detector:
    """Learns what is normal while it reads, so feed it events in time order.

    Only successful logins teach it. Someone hammering the door with wrong
    passwords cannot slowly make that look normal.
    """

    def __init__(self, threshold=0.5, prior=0.01, window=60, learn=20):
        self.threshold = threshold
        self.prior = prior
        self.window = window
        self.learn = learn  # logins needed before a user's IP and hours are judged
        # TODO: slow guessing gets past this, one try every few minutes never adds up
        self.failures = SlidingWindow(window)
        self.usual_failures = RunningStats()  # wrong tries before a login that worked
        self.ips = defaultdict(set)
        self.hours = defaultdict(Counter)
        self.checked = Counter()  # normal logins each signal was tested on
        self.fired = Counter()  # and how often it went off anyway

    def check(self, event):
        """Return (chance of an attack, reasons) for one login."""
        if event.ok:
            failures = self.failures.count(event.ip, event.time)
        else:
            failures = self.failures.add(event.ip, event.time)

        signals = self._signals(event, failures)
        score = bayes(self.prior, [
            (GIVEN_ATTACK[name], given_normal) if why else (1 - GIVEN_ATTACK[name], 1 - given_normal)
            for name, (why, given_normal) in signals.items()
        ])
        if event.ok and score < self.threshold:
            self._learn(event, failures, signals)
        return score, tuple(why for why, _ in signals.values() if why)

    def _signals(self, event, failures):
        """For each signal we can judge: a reason (None if quiet) and P(it goes off | normal)."""
        z = self.usual_failures.z(failures)
        if z >= Z_LIMIT:
            signals = {"burst": (f"{failures} failed logins from this IP in {self.window} s", tail_bound(z))}
        else:
            signals = {"burst": (None, tail_bound(Z_LIMIT))}

        user, hours = event.user, self.hours.get(event.user)
        if hours and sum(hours.values()) >= self.learn:
            known = event.ip in self.ips[user]
            signals["new_ip"] = (None if known else f"{user} never came from this IP before",
                                 self._false_alarm_rate("new_ip"))
            near = sum(hours[(event.time.hour + step) % 24] for step in (-1, 0, 1))
            usual = near / sum(hours.values()) >= 0.03
            signals["odd_hour"] = (None if usual else f"{user} rarely logs in around {event.time:%H}:00",
                                   self._false_alarm_rate("odd_hour"))
        return signals

    def _false_alarm_rate(self, name):
        # +1 and +2 so that something we have never seen counts as rare, not impossible
        return (self.fired[name] + 1) / (self.checked[name] + 2)

    def _learn(self, event, failures, signals):
        self.usual_failures.add(failures)
        self.ips[event.user].add(event.ip)
        self.hours[event.user][event.time.hour] += 1
        for name, (why, _) in signals.items():
            self.checked[name] += 1
            self.fired[name] += bool(why)


def find_alerts(events, detector):
    """Yield one alert per IP until that IP has been quiet for 10 minutes."""
    last = {}
    for event in events:
        score, reasons = detector.check(event)
        if score < detector.threshold:
            continue
        ongoing = event.ip in last and event.time - last[event.ip] < QUIET
        last[event.ip] = event.time
        if not ongoing:
            yield Alert(event, score, reasons)
