"""Score each login and say why it looks odd."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import timedelta

from .parser import LoginEvent
from .score import RunningStats, bayes, tail_bound
from .window import SlidingWindow

# How often each signal shows up during an attack. These are guesses, not measurements.
GIVEN_ATTACK = {"guessing": 0.7, "new_ip": 0.9, "odd_hour": 0.5}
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

    def __init__(self, threshold=0.5, prior=0.01, window=60, slow_window=3600, learn=20):
        self.threshold = threshold
        self.prior = prior
        self.window = window
        self.slow_window = slow_window
        self.learn = learn  # logins needed before a user's IP and hours are judged
        self.failures = SlidingWindow(window)  # catches hammering
        self.slow_failures = SlidingWindow(slow_window)  # catches one try every few minutes
        self.usual_failures = RunningStats()  # wrong tries before a login that worked
        self.usual_slow = RunningStats()  # the same, over the slow window
        self.ips = defaultdict(set)
        self.hours = defaultdict(Counter)
        self.checked = Counter()  # normal logins each signal was tested on
        self.fired = Counter()  # and how often it went off anyway

    def check(self, event):
        """Return (chance of an attack, reasons) for one login."""
        if event.ok:
            failures = self.failures.count(event.ip, event.time)
            slow = self.slow_failures.count(event.ip, event.time)
        else:
            failures = self.failures.add(event.ip, event.time)
            slow = self.slow_failures.add(event.ip, event.time)

        signals = self._signals(event, failures, slow)
        score = bayes(self.prior, [
            (GIVEN_ATTACK[name], given_normal) if why else (1 - GIVEN_ATTACK[name], 1 - given_normal)
            for name, (why, given_normal) in signals.items()
        ])
        if event.ok and score < self.threshold:
            self._learn(event, failures, slow, signals)
        return score, tuple(why for why, _ in signals.values() if why)

    def _signals(self, event, failures, slow):
        """For each signal we can judge: a reason (None if quiet) and P(it goes off | normal)."""
        # Both windows count the same failures, so they make one signal: whichever looks
        # stranger. Two signals would hold one forgotten password against you twice.
        z, slow_z = self.usual_failures.z(failures), self.usual_slow.z(slow)
        count, span = failures, f"{self.window} s"
        if slow_z > z:
            z, count, span = slow_z, slow, f"{self.slow_window // 60} min"
        if z >= Z_LIMIT:
            signals = {"guessing": (f"{count} failed logins from this IP in {span}", tail_bound(z))}
        else:
            signals = {"guessing": (None, tail_bound(Z_LIMIT))}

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

    def _learn(self, event, failures, slow, signals):
        self.usual_failures.add(failures)
        self.usual_slow.add(slow)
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
