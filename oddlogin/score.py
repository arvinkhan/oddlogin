"""The statistics behind an alert."""
from math import sqrt


class RunningStats:
    """Mean and standard deviation of a stream, without storing it (Welford's method)."""

    def __init__(self):
        self.n = 0
        self.mean = 0.0
        self._squares = 0.0

    def add(self, x):
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        self._squares += delta * (x - self.mean)

    @property
    def std(self):
        return sqrt(self._squares / self.n) if self.n else 0.0

    def z(self, x, floor=1.0):
        """How many standard deviations x is above the mean.

        On a quiet server the standard deviation is close to zero, and then one
        mistyped password looks like a disaster. The floor stops that.
        """
        return (x - self.mean) / max(self.std, floor)


def tail_bound(z):
    """The most often a value can land z or more standard deviations above the mean.

    This is Cantelli's inequality. It holds for any distribution, which matters
    because failed logins look nothing like a bell curve.
    """
    return 1 / (1 + z * z) if z > 0 else 1.0


def bayes(prior, signals):
    """Chance of an attack, given signals treated as independent.

    signals: (P(signal | attack), P(signal | normal)) pairs.
    """
    attack, normal = prior, 1 - prior
    for given_attack, given_normal in signals:
        attack *= given_attack
        normal *= given_normal
    return attack / (attack + normal)
