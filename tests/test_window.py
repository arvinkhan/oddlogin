import unittest
from datetime import datetime, timedelta

from oddlogin.window import SlidingWindow

T0 = datetime(2026, 12, 16, 2, 0, 0)


def after(seconds):
    return T0 + timedelta(seconds=seconds)


class WindowTest(unittest.TestCase):
    def test_old_events_drop_out(self):
        w = SlidingWindow(60)
        self.assertEqual([w.add("ip", after(s)) for s in (0, 30, 75)], [1, 2, 2])

    def test_an_event_exactly_one_window_old_is_gone(self):
        w = SlidingWindow(60)
        w.add("ip", T0)
        self.assertEqual(w.count("ip", after(59)), 1)
        self.assertEqual(w.count("ip", after(60)), 0)

    def test_keys_do_not_mix_and_empty_ones_are_forgotten(self):
        w = SlidingWindow(60)
        w.add("a", T0)
        self.assertEqual(w.count("b", T0), 0)
        w.count("a", after(500))
        self.assertEqual((len(w.events), len(w.counts)), (0, 0))


if __name__ == "__main__":
    unittest.main()
