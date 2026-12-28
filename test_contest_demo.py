import json
import unittest


class ContestDemoTests(unittest.TestCase):
    def test_real_history_all_modes_or_explicit_missing_ai(self):
        import contest_demo as demo

        result = demo.build_report()
        self.assertEqual(len(result['windows']), 5)
        for window in result['windows']:
            self.assertEqual(window['samples'], 57)
            self.assertEqual(set(window['strategies']),
                             {'hold', 'reweight', 'static_lp', 'active_lp', 'ai'})
            hold = window['strategies']['hold']
            self.assertEqual(hold['cost'], 0)
            self.assertEqual(hold['working'], 0)
            for name, row in window['strategies'].items():
                if row['status'] != 'available':
                    self.assertEqual(name, 'ai')
                    self.assertNotIn('return', row)
                    continue
                self.assertAlmostEqual(row['nav'], 1 + row['return'])
                self.assertAlmostEqual(sum(row['expenses'].values()), row['cost'])
                self.assertEqual(len(row['tokens_gross']), 3)
                self.assertTrue(0 <= row['coverage'] <= 1)
                self.assertTrue(0 <= row['working'] <= 1)
                self.assertGreaterEqual(row['drawdown'], 0)
                if name == 'hold':
                    self.assertEqual(row['token_delta_vs_hold'], [0, 0, 0])
        self.assertEqual(result, demo.build_report())
        self.assertIn('not_independent', result['limitations'])
        self.assertIn('ai', result['comparisons'])

    def test_rejects_unbound_or_malformed_ai_archive(self):
        import contest_demo as demo
        from adaptive import card
        from basket import history

        rows = history()
        windows = [rows[i:i + 57] for i in demo.OFFSETS]
        cards = [card(w) for w in windows]
        archive = {'model': 'test-only-not-real-evidence',
                   'prompt': 'Rows: ' + json.dumps(cards) + '.',
                   'votes': [{'action': 'OPEN'} for _ in windows],
                   'reasons': ['fixture only'] * 5}
        self.assertEqual(demo.validate_votes(archive, windows), archive['votes'])
        archive['votes'][0]['amount'] = 1
        with self.assertRaises(ValueError):
            demo.validate_votes(archive, windows)
        archive['votes'][0] = {'action': 'OPEN'}
        archive['prompt'] = 'Rows: [[0, 0, 0]].'
        with self.assertRaises(ValueError):
            demo.validate_votes(archive, windows)
        archive['prompt'] = 'Rows: ' + json.dumps(cards) + '.'
        archive['votes'] = archive['votes'][:4]
        with self.assertRaises(ValueError):
            demo.validate_votes(archive, windows)

    def test_metrics_match_existing_engines(self):
        import contest_demo as demo
        from active import simulate
        from adaptive import evaluate
        from basket import history, source

        rows = history()[:57]
        times = [r['ts'] for r in source()[:57]]
        report = demo.build_report()['windows'][0]['strategies']
        for name, mode in [('hold', 'hold'), ('static_lp', 'static'),
                           ('active_lp', 'active')]:
            expected = simulate(rows, times, mode)
            self.assertAlmostEqual(report[name]['return'], expected['ret'])
            self.assertAlmostEqual(report[name]['coverage'], expected['coverage'])
        self.assertAlmostEqual(report['reweight']['return'],
                               evaluate(rows, 'dynamic')['ret'])

    def test_cli_json_is_serializable_without_writes(self):
        import contest_demo as demo
        output = demo.render(demo.build_report())
        self.assertIn('не доказательство', output)
        self.assertIn('active_lp', output)
        self.assertEqual(json.loads(json.dumps(demo.build_report()))['schema'], 1)

    def test_ai_fixture_is_replay_only_and_accounting_matches(self):
        import contest_demo as demo
        from adaptive import evaluate
        from basket import history, prices, source, value

        rows = history()[:57]
        times = [r['ts'] for r in source()[:57]]
        for action in ('OPEN', 'HOLD'):
            raw = evaluate(rows, 'ai', {'action': action})
            summary = demo.summarize(
                rows, raw, adaptive=True, ai=True,
                activity=demo.adaptive_activity(rows, times, raw))
            self.assertAlmostEqual(summary['nav'],
                                   value(summary['tokens_gross'], prices(rows[-1]))
                                   - summary['cost'])
            self.assertAlmostEqual(sum(summary['expenses'].values()), summary['cost'])
            self.assertEqual(summary['expenses']['ai'], demo.AI_COST)
            if action == 'HOLD':
                self.assertEqual(summary['coverage'], 0)
            else:
                self.assertGreater(summary['coverage'], 0)
                self.assertGreater(summary['working'], 0)

    def test_summary_costs_and_accumulation_are_explicit(self):
        import contest_demo as demo
        from basket import history, prices, value

        rows = history()
        report = demo.build_report()
        for offset, window in zip(demo.OFFSETS, report['windows'], strict=True):
            for row in window['strategies'].values():
                if row['status'] != 'available':
                    continue
                self.assertAlmostEqual(
                    row['nav'], value(row['tokens_gross'], prices(rows[offset + 56]))
                    - row['cost'])


if __name__ == '__main__':
    unittest.main()
