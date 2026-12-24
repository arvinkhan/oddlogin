import unittest
from datetime import datetime

from oddlogin.parser import parse_line, read_events


class ParserTest(unittest.TestCase):
    def test_failed_login_for_unknown_user(self):
        e = parse_line("Dec 16 02:14:03 server sshd[812]: Failed password for invalid user admin "
                       "from 203.0.113.7 port 40022 ssh2", 2026)
        self.assertEqual((e.time, e.user, e.ip, e.ok),
                         (datetime(2026, 12, 16, 2, 14, 3), "admin", "203.0.113.7", False))

    def test_key_login_on_a_single_digit_day(self):
        e = parse_line("Dec  7 09:01:44 server sshd[90]: Accepted publickey for asha "
                       "from 10.0.0.11 port 51234 ssh2: ED25519 SHA256:abc", 2026)
        self.assertTrue(e.ok)
        self.assertEqual(e.time.day, 7)

    def test_iso_timestamps_and_the_new_process_name(self):
        e = parse_line("2026-12-16T02:14:03.120455+05:30 server sshd-session[812]: Failed password "
                       "for root from 2001:db8::7 port 40022 ssh2", 1999)
        self.assertEqual((e.time.year, e.time.hour, e.ip), (2026, 2, "2001:db8::7"))

    def test_new_year_does_not_send_time_backwards(self):
        lines = ["Dec 31 23:59:58 s sshd[1]: Failed password for root from 203.0.113.7 port 1 ssh2",
                 "Jan  1 00:00:01 s sshd[2]: Failed password for root from 203.0.113.7 port 2 ssh2"]
        self.assertEqual([e.time.year for e in read_events(lines, 2026)], [2026, 2027])

    def test_other_lines_are_skipped(self):
        lines = ["Dec 16 02:14:03 server sshd[812]: Connection closed by 203.0.113.7", "", "garbage"]
        self.assertEqual(list(read_events(lines, 2026)), [])


if __name__ == "__main__":
    unittest.main()
