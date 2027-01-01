import unittest
from datetime import datetime, timedelta

from oddlogin.detector import Detector, find_alerts
from oddlogin.parser import LoginEvent

DAY = datetime(2026, 12, 1)
HOME = "10.0.0.11"


def trained(days=40):
    """A detector that has watched asha log in from home, 9 to 17, for weeks."""
    detector = Detector()
    for day in range(days):
        for hour in (9, 12, 17):
            detector.check(LoginEvent(DAY + timedelta(days=day, hours=hour), "asha", HOME, True))
    return detector, DAY + timedelta(days=days)


class DetectorTest(unittest.TestCase):
    def test_a_new_ip_alone_is_not_an_alert(self):
        detector, today = trained()
        score, reasons = detector.check(LoginEvent(today + timedelta(hours=12), "asha", "198.51.100.4", True))
        self.assertLess(score, 0.5)
        self.assertEqual(len(reasons), 1)

    def test_a_new_ip_at_3_am_is(self):
        detector, today = trained()
        score, reasons = detector.check(LoginEvent(today + timedelta(hours=3), "asha", "203.0.113.9", True))
        self.assertGreater(score, 0.5)
        self.assertEqual(reasons, ("asha never came from this IP before", "asha rarely logs in around 03:00"))

    def test_two_typos_are_fine(self):
        detector, today = trained()
        start = today + timedelta(hours=9)
        events = [LoginEvent(start + timedelta(seconds=s), "asha", HOME, ok) for s, ok in ((0, False), (6, False), (15, True))]
        self.assertEqual(list(find_alerts(events, detector)), [])

    def test_password_hammering_gives_one_alert_not_a_hundred(self):
        detector, today = trained()
        events = [LoginEvent(today + timedelta(seconds=s), "root", "203.0.113.7", False) for s in range(100)]
        alerts = list(find_alerts(events, detector))
        self.assertEqual(len(alerts), 1)
        self.assertIn("failed logins from this IP", alerts[0].reasons[0])

    def test_guessing_too_slow_for_the_one_minute_window_is_caught(self):
        for gap in (12, 180):  # seconds between tries
            with self.subTest(gap=gap):
                detector, today = trained()
                events = [LoginEvent(today + timedelta(seconds=gap * n), "root", "203.0.113.7", False) for n in range(40)]
                alerts = list(find_alerts(events, detector))
                self.assertEqual(len(alerts), 1)
                self.assertIn("failed logins from this IP in 60 min", alerts[0].reasons[0])

    def test_a_forgotten_password_is_not_counted_twice(self):
        detector, today = trained()
        start = today + timedelta(hours=9)
        events = [LoginEvent(start + timedelta(seconds=5 * n), "asha", HOME, n == 10) for n in range(11)]
        self.assertEqual(list(find_alerts(events, detector)), [])

    def test_it_does_not_learn_from_an_attack(self):
        detector, today = trained()
        before = detector.usual_failures.n
        for s in range(300):
            detector.check(LoginEvent(today + timedelta(seconds=s), "asha", "203.0.113.7", False))
        detector.check(LoginEvent(today + timedelta(hours=3), "asha", "203.0.113.9", True))
        self.assertEqual(detector.usual_failures.n, before)
        self.assertEqual(detector.ips["asha"], {HOME})

    def test_new_users_are_not_judged_on_ip_or_hour(self):
        score, reasons = Detector().check(LoginEvent(DAY, "newbie", HOME, True))
        self.assertEqual(reasons, ())


if __name__ == "__main__":
    unittest.main()
