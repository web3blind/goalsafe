import unittest

from basket import history, source, trial


class Active(unittest.TestCase):
    def test_active(self):
        from active import simulate

        rows = history()[225:]
        times = [r["ts"] for r in source()][225:]
        x = simulate(rows, times, "active")
        self.assertGreater(x["moves"], 0)
        self.assertGreater(x["working"], simulate(rows, times, "static")["working"])
        self.assertLessEqual(x["moves"], 6)
        self.assertEqual(simulate(rows, times, "active", stop=1)["moves"], 0)
        self.assertEqual(simulate(rows, times, "active", stop=0)["coverage"], 0)
        self.assertEqual(simulate(rows, times, "active", gas=0.01)["moves"], 0)
        self.assertEqual(
            simulate(rows[:30], times[:30], "active")["log"],
            [a for a in x["log"] if a[0] < 29],
        )

    def test_static(self):
        from active import simulate

        rows = history()[:57]
        times = [r["ts"] for r in source()][:57]
        x = simulate(rows, times, "static", gas=0)
        self.assertAlmostEqual(x["ret"], trial(rows, "static")["ret"])
        self.assertAlmostEqual(x["fees"], trial(rows, "static")["fee"])
        self.assertEqual(x["moves"], 0)
        self.assertAlmostEqual(
            simulate(rows[:1] * 57, times, "static")["working"], 0.30
        )
        with self.assertRaises(ValueError):
            simulate(rows, times[::-1], "static")
