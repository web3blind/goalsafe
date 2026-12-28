"""Synthetic offline evidence only; no signing, wallets or public writes."""

import tempfile
import unittest
from pathlib import Path

import controller
import limits
from test_controller import ControllerRPC
from test_entry import MANAGER, OPERATOR


def trusted_report(*, manager, operator, block_hash, assets, now):
    return {
        "chain_id": 8453,
        "manager": manager,
        "operator": operator,
        "block_hash": block_hash,
        "assets": sorted(assets),
        "checked_at": now,
        "expires_at": now + 60,
        "allowed": True,
        "complete": True,
        "critical": False,
        "environment": "mainnet",
        "evidence_id": "synthetic-offline-only",
        "coverage": {
            key: True
            for key in (
                "base_health",
                "eth_finality",
                "usdc_assurance",
                "security",
                "events",
                *(("cbbtc_backing_redemption",) if "cbBTC" in assets else ()),
            )
        },
    }


class MandateTests(unittest.TestCase):

    def candidate(self, rpc):
        return controller._planner(rpc).prepare(MANAGER, OPERATOR, now=10001)

    def approve(self, rpc, candidate=None, provider=trusted_report):
        import mandate

        return mandate.open_check(rpc=rpc, risk_report_provider=provider)(
            self.candidate(rpc) if candidate is None else candidate,
            manager=MANAGER,
            operator=OPERATOR,
            now=10001,
        )





















if __name__ == "__main__":
    unittest.main()
