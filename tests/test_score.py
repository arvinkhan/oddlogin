import random
import statistics
import unittest

from oddlogin.score import RunningStats, bayes, tail_bound


class StatsTest(unittest.TestCase):
    def test_matches_the_textbook_formula(self):
        data = [random.Random(1).gauss(50, 9) for _ in range(500)]
        s = RunningStats()
        for x in data:
            s.add(x)
        self.assertAlmostEqual(s.mean, statistics.mean(data))
        self.assertAlmostEqual(s.std, statistics.pstdev(data))

    def test_z(self):
        s = RunningStats()
        for x in (2, 4, 4, 4, 5, 5, 7, 9):
            s.add(x)
        self.assertAlmostEqual(s.z(9), 2.0)

    def test_floor_keeps_a_flat_history_from_blowing_up(self):
        s = RunningStats()
        for _ in range(100):
            s.add(0)
        self.assertEqual(s.z(2), 2.0)


class TailBoundTest(unittest.TestCase):
    def test_no_data_set_breaks_the_bound(self):
        rng = random.Random(2)
        for _ in range(200):
            data = [rng.choice([0, 0, 0, 0, 1, 2, 30]) for _ in range(50)]
            mean, std = statistics.mean(data), statistics.pstdev(data)
            for z in (0.5, 1, 2, 4):
                share = sum(x >= mean + z * std for x in data) / len(data)
                self.assertLessEqual(share, tail_bound(z) + 1e-9)


class BayesTest(unittest.TestCase):
    def test_one_strong_signal_is_not_enough_when_attacks_are_rare(self):
        self.assertAlmostEqual(bayes(0.001, [(0.99, 0.01)]), 0.0902, places=4)

    def test_two_of_them_are(self):
        self.assertAlmostEqual(bayes(0.001, [(0.99, 0.01)] * 2), 0.9075, places=4)

    def test_no_signals_leaves_the_prior_alone(self):
        self.assertEqual(bayes(0.01, []), 0.01)


if __name__ == "__main__":
    unittest.main()
