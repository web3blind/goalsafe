"""Synthetic journeys patch only physical signing/crypto boundaries, in tests.

Production-refusal tests do not replace either boundary. No key or live transport.
"""
import json
import os
import unittest
from contextlib import closing
from decimal import Decimal as D
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import controller
import limits
import live_runner
from test_admit497 import AdmissionTests
from test_dual497 import DualTests
from test_mandate import trusted_report
from test_planning_menu import WireOnly
from test_service_provider import MANAGER, NOW, OPERATOR


class FenceTests(unittest.TestCase):
    setUp = AdmissionTests.setUp
    rows = AdmissionTests.rows
    install_dual = DualTests.install_dual

    def run_selected(self, c, sign, post, pair='ETH/USDC', direction='decrease'):
        import events
        old = next(D(p['principal_usd']) for p in self.old if '/'.join(p['symbols']) == pair)
        advisor = WireOnly(pair, direction, old)
        report = trusted_report(manager=MANAGER, operator=OPERATOR,
                                block_hash=c.head()['hash'], assets=('ETH', 'USDC', 'cbBTC'), now=NOW)
        stamp = events.utcnow().isoformat()
        rss = ('<rss><channel><lastBuildDate>'+stamp+'</lastBuildDate><item><pubDate>'+stamp+
               '</pubDate><title>Synthetic publication</title><link>https://blog.ethereum.org/synthetic-offline-only</link></item></channel></rss>').encode()
        with patch('events.fetch_public', return_value=rss):
            result = controller.run(self.path, MANAGER, OPERATOR, risk_check=lambda *a, **k: None,
                sign=sign, post=post, rpc=c, clock=lambda: int(c.head()['timestamp'], 16),
                service_check=self.check, service_evidence=self.provider, advisor=advisor,
                risk_source=SimpleNamespace(report=report))
        self.assertEqual(advisor.calls, 1, result)
        return result

    def real_cycle(self, c, sign=None):
        # In particular, NO substitutions for the physical guard or verifier.
        return controller.run(self.path, MANAGER, OPERATOR, risk_check=lambda *a, **k: None,
            sign=c.sign if sign is None else sign, post=c.post, rpc=c,
            clock=lambda: int(c.head()['timestamp'], 16),
            service_check=self.check, service_evidence=self.provider)

    def execute(self, db, sign, post, action, calldata, transaction):
        return controller._execute(
            path=self.path, db=db, manager=MANAGER, operator=OPERATOR,
            sign=sign, post=post, rpc=Mock(side_effect=AssertionError('no RPC expected')),
            clock=lambda: NOW, candidate={'action': action, 'calldata': calldata},
            mandate={}, tx=transaction, fees=None, quote={}, safe={}, latest={},
            planner=None, value={}, timestamp=NOW)
