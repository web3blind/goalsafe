import unittest

from basket import history


class Adaptive(unittest.TestCase):
    def test_replay(self):
        from adaptive import card, evaluate

        w = history()[:57]
        self.assertEqual(card(w[:13]), card(w))
        a = evaluate(w, "ai", {"action": "OPEN", "amount": 1})
        self.assertEqual(a["lp"], 0)
        self.assertEqual(evaluate(w, "rules", events=[(4, 2, "stop")])["lp"], 0)
        self.assertGreater(evaluate(w, "rules")["lp"], 0)
        self.assertEqual(
            evaluate(w, "rules"), evaluate(w, "ai", {"action": "OPEN"}, ai_cost=0)
        )

    def test_event(self):
        from adaptive import policy

        w = history()[:5]
        e = [(4, 1, "stop")]
        self.assertEqual(policy(w[:4], e), policy(w[:4], []))
        t, blocked = policy(w, e)
        assert t is not None
        self.assertEqual(t[1], 0)
        self.assertIn(1, blocked)
        self.assertAlmostEqual(sum(t), 1)
        self.assertIsNone(policy(w, [(1, 2, "stop")])[0])
