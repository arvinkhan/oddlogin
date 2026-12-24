"""Count recent events per key."""
from collections import Counter, deque
from datetime import timedelta


class SlidingWindow:
    """How many events each key had in the last few seconds.

    Every event is added once and dropped once, so the work per event stays
    constant on average, and memory only holds what is inside the window.
    Events have to arrive in time order, which log lines do.
    """

    def __init__(self, seconds):
        self.span = timedelta(seconds=seconds)
        self.events = deque()  # (time, key), oldest first
        self.counts = Counter()

    def add(self, key, now):
        self.events.append((now, key))
        self.counts[key] += 1
        return self.count(key, now)

    def count(self, key, now):
        while self.events and self.events[0][0] <= now - self.span:
            old = self.events.popleft()[1]
            self.counts[old] -= 1
            if not self.counts[old]:
                del self.counts[old]
        return self.counts[key]
