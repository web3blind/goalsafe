"""Offline valuation contracts; live reads are a separate manual CLI check."""

import contextlib
import io
import json
import unittest
from decimal import Decimal, localcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import inventory as inv
import oracle_check as oc
import valuation as v

MANAGER = "0x" + "1" * 40
ORACLE = "0x" + "2" * 40
FEED = "0x" + "3" * 40
Q96 = 2**96


def encoded(*numbers):
    return "0x" + "".join(format(n % 2**256, "064x") for n in numbers)


class FixtureRPC:
    def __init__(self, *, positions=1):
        self.calls = []
        self.positions = positions
        self.head = {
            "number": "0x123",
            "hash": "0x" + "a" * 64,
            "timestamp": hex(10000),
        }
        self.reorg = False
        self.chain = 8453
        self.stale = False
        self.sequencer_down = False
        self.bad_decimals = False
        self.unconfigured = False
        self.incomplete_round = False
        self.free = {
            "ETH": 10**18,
            "USDC": 50 * 10**6,
            "cbBTC": 10**8,
            "USDT": 2 * 10**6,
        }
        self.sqrt = (
            Q96 + Q96 // 100000
        )  # Inside tick zero, NOT exactly its lower price.
        self.prices = {"ETH": 2000, "USDC": 1, "cbBTC": 100000, "USDT": 1}
        self.token1 = oc.TOKENS["USDC"]

    def __call__(self, method, params):
        self.calls.append((method, params))
        if method == "eth_chainId":
            return hex(self.chain)
        if method == "eth_getBlockByNumber":
            return (
                {**self.head, "hash": "0x" + "b" * 64}
                if self.reorg and params[0] != "safe"
                else self.head.copy()
            )
        if method in {"eth_getCode", "eth_getBalance", "eth_call"} and params[-1] != {
            "blockHash": self.head["hash"],
            "requireCanonical": True,
        }:
            raise AssertionError("state read not hash-pinned")
        if method == "eth_getCode":
            return inv.CLONE_CODE if params[0] == MANAGER else "0x01"
        if method == "eth_getBalance":
            return hex(self.free["ETH"])
        if method != "eth_call":
            raise AssertionError("non-read method")
        call = params[0]
        selector = call["data"][2:10]
        arg = int(call["data"][10:] or "0", 16)
        symbol = next((s for s, a in v.TOKENS.items() if int(a, 16) == arg), "ETH")
        target_symbol = next((s for s, a in v.TOKENS.items() if a == call["to"]), None)
        results = {
            "POOL_MANAGER()": (int(inv.POOL_MANAGER, 16),),
            "openPositionCount()": (self.positions,),
            "openSalts(uint256)": (7,),
            "positionOf(bytes32)": (
                0,
                int(self.token1, 16),
                3000,
                60,
                0,
                -120,
                120,
                10**12,
                9000,
            ),
            "extsload(bytes32)": (self.sqrt | (3000 << 208),),
            "priceOracle()": (int(ORACLE, 16),),
            "balanceOf(address)": (
                self.free[target_symbol] if target_symbol is not None else 0,
            ),
            "decimals()": (
                (v.DECIMALS[target_symbol] + int(self.bad_decimals))
                if target_symbol
                else 8,
            ),
            "feeds(address)": (
                0 if self.unconfigured else int(FEED, 16),
                100,
                8,
                v.DECIMALS[symbol],
            ),
            "feedBounds(address)": (0, 0),
            "sequencerUptimeFeed()": (int(FEED, 16) if self.sequencer_down else 0,),
            "sequencerGracePeriod()": (30,),
        }
        if selector == oc.digest(b"latestRoundData()")[:8]:
            # All asset feeds share a fixture address; last feeds(address) gives its symbol.
            if self.sequencer_down:
                return encoded(1, 1, 9000, 9900, 1)
            asset_call = next(
                p[0]
                for m, p in reversed(self.calls[:-1])
                if m == "eth_call"
                and p[0]["data"][2:10] == oc.digest(b"feeds(address)")[:8]
            )
            currency = int(asset_call["data"][10:], 16)
            s = next(s for s, a in v.TOKENS.items() if int(a, 16) == currency)
            return encoded(
                10,
                self.prices[s] * 10**8,
                9800,
                9800 if self.stale else 9990,
                9 if self.incomplete_round else 10,
            )
        for signature, numbers in results.items():
            if selector == oc.digest(signature.encode())[:8]:
                return encoded(*numbers)
        raise AssertionError("unexpected selector")








if __name__ == "__main__":
    unittest.main()
