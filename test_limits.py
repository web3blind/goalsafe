import tempfile
import unittest
from pathlib import Path

import limits


class Limits(unittest.TestCase):
    def test_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "orders.db"

            def reserve(t, **kw):
                return limits.reserve(
                    db,
                    t,
                    **dict(
                        {
                            "digest": "a" * 64,
                            "nonce": 0,
                            "wei": 5000000000000,
                            "price_e8": 150000000000,
                            "principal": 50000000,
                        },
                        **kw,
                    ),
                )

            limits.initialize(db)
            with self.assertRaisesRegex(ValueError, "nonce mismatch"):
                reserve(10000, nonce=7)
            reserve(10000)
            with self.assertRaises(ValueError):
                reserve(15000, digest="b" * 64, nonce=1, principal=0)
            limits.settle(db, "a" * 64, 10010, 4000000000000, True)
            with self.assertRaises(ValueError):
                reserve(13609, digest="b" * 64, nonce=1, principal=0)
            with self.assertRaises(ValueError):
                reserve(13610, digest="b" * 64, nonce=1, principal=1)
            reserve(13610, digest="b" * 64, nonce=1, principal=0)

    def test_fee_and_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "orders.db"
            limits.initialize(db)
            with self.assertRaises(FileExistsError):
                limits.initialize(db)

            def attempt(n, wei):
                limits.reserve(
                    db,
                    10000 * n,
                    digest=str(n) * 64,
                    nonce=n,
                    wei=wei,
                    price_e8=100000000000,
                    principal=0,
                )

            with self.assertRaises(ValueError):
                attempt(0, 10**13 + 1)
            attempt(0, 10**13)
            limits.settle(db, "0" * 64, 2, 10**13, False)
            with self.assertRaises(ValueError):
                attempt(1, 10**13)
