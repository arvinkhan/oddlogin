import tempfile
import unittest
from pathlib import Path

from oddlogin.evaluate import measure
from oddlogin.parser import read_events
from oddlogin.simulate import START, simulate, write_log


class SimulateTest(unittest.TestCase):
    def test_a_written_log_reads_back_the_same(self):
        log = simulate(seed=3)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "auth.log"
            write_log(path, log)
            with open(path, encoding="utf-8") as lines:
                self.assertEqual(list(read_events(lines, START.year)), [event for event, _ in log])

    def test_results_do_not_quietly_get_worse(self):
        precision, recall, *_ = measure(range(20), 0.5)
        self.assertGreater(precision, 0.9)
        self.assertGreater(recall, 0.5)


if __name__ == "__main__":
    unittest.main()
