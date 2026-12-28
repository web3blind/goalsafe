"""Public archive integrity and offline replay contracts; no saved AI votes."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch


DIGESTS = {
    'earlier.jsonl': 'e71b1f27c073350ecddd64bc4fecd1cffe7925c277e64224bb298230bb456172',
    'aligned.jsonl': '7f6d88c3a437baa737b6c637c45f662a83504410f45ec4449d1ad8f3f24dbc01',
    'triangle.jsonl': 'aaf1d42b4bc116e87736d20d52435767476c2054f62ccce58e8eb87249d3c116',
}


class PublicReplay(unittest.TestCase):
    def test_exact_public_market_archive_and_schema(self):
        data = Path('data')
        self.assertEqual({p.name for p in data.iterdir()}, set(DIGESTS) | {'contracts.json'})
        for name, digest in DIGESTS.items():
            raw = (data / name).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            rows = [json.loads(line) for line in raw.splitlines()]
            self.assertEqual(len(rows), {'earlier.jsonl':225,'aligned.jsonl':57,'triangle.jsonl':282}[name])
            for row in rows:
                self.assertEqual(set(row), {'hash','raw'} if name == 'triangle.jsonl' else {'block','ts','hash','raw'})
                self.assertRegex(row['hash'], r'^0x[0-9a-f]{64}$')
                for encoded in row['raw']:
                    self.assertRegex(encoded, r'^0x[0-9a-f]{384}$')
        from basket import history, source
        archive = source()
        triangle = [json.loads(line) for line in (data/'triangle.jsonl').read_text().splitlines()]
        self.assertEqual([x['hash'] for x in archive], [x['hash'] for x in triangle])
        self.assertEqual(len(history()), 282)

    def test_missing_ai_is_not_replaced_by_synthetic_votes(self):
        import contest_demo
        result = contest_demo.build_report()
        self.assertIsNone(result['ai_model'])
        self.assertEqual(result['comparisons']['ai'], {'status':'unavailable'})
        for row in result['windows']:
            self.assertEqual(row['strategies']['ai']['status'], 'unavailable')
            self.assertNotIn('return', row['strategies']['ai'])

    def test_forked_market_history_is_rejected(self):
        import basket
        original = basket.source()
        original[0]['hash'] = '0x' + '0' * 64
        with patch.object(basket, 'source', return_value=original):
            with self.assertRaisesRegex(ValueError, 'fork'):
                basket.history()


if __name__ == '__main__':
    unittest.main()
