"""Read-only entry planner contracts; no keys, signing or broadcasting."""

import itertools
import unittest
from fractions import Fraction
from unittest.mock import patch

import depth
import entry
import oracle_check as oc
import shadow
import valuation
from decision import _amounts as decision_amounts
from test_valuation import MANAGER, FixtureRPC, encoded


class EntryRPC(FixtureRPC):
    def __init__(self, pair="ETH/USDC"):
        super().__init__(positions=0)
        self.head["number"] = hex(10000)
        self.free = dict.fromkeys(self.free, 0)
        self.free["USDC"] = 50_000_000
        self.pair = pair
        self.tick = -200312 if pair == "ETH/USDC" else -69082
        self.sqrt = valuation.sqrt_at_tick(self.tick)
        # Oracle and spot are deliberately consistent, with real token decimals.
        price = Fraction(self.sqrt**2, 2**192)
        self.prices["ETH"] = int(price * 10**12)
        self.prices["cbBTC"] = int(100 / price)
        self.blocked = False
        self.withdraw = False
        self.logs = []
        self.simulation_reverts = False
        self.impact = Fraction(0)
        self.history_move = 0
        a, b = pair.split("/")
        self.key = [int(depth.TOKENS[a], 16), int(depth.TOKENS[b], 16), 500, 10, 0]

    def __call__(self, method, params):
        if method == "eth_getBlockByNumber":
            self.calls.append((method, params))
            n = 10000 if params[0] == "safe" else int(params[0], 16)
            return {
                "number": hex(n),
                "hash": "0x" + format(n, "064x"),
                "timestamp": hex(10000 - (10000 - n) * 2),
            }
        if method == "eth_getLogs":
            self.calls.append((method, params))
            return self.logs
        if method == "eth_call":
            data = params[0]["data"]
            selector = data[2:10]
            results = {
                "priceOracle()": (int(shadow.ORACLE, 16),),
                "TOKEN_ID()": (1,),
                "ownerOf(uint256)": (int(OPERATOR if self.withdraw else MANAGER, 16),),
                "getApproved(uint256)": (0,),
                "operatorCount()": (1,),
                "operatorList(uint256)": (int(OPERATOR, 16),),
                "operators(address)": (1,),
                "isApprovedForAll(address,address)": (0,),
                "poolCount()": (1,),
                "pools(uint256)": tuple(self.key),
                "poolManager()": (int(depth.MANAGER, 16),),
                shadow.CHECK: (int(not self.blocked),),
            }
            for signature, values in results.items():
                if selector == oc.digest(signature.encode())[:8]:
                    self.calls.append((method, params))
                    return encoded(*values)
            if selector == oc.digest(b"extsload(bytes32,uint256)")[:8]:
                self.calls.append((method, params))
                tick = self.tick
                if params[-1]["blockHash"] != "0x" + format(10000, "064x"):
                    tick -= self.history_move
                sqrt = valuation.sqrt_at_tick(tick)
                return encoded(
                    32, 4, sqrt | ((tick % 2**24) << 160) | (500 << 208), 0, 0, 10**24
                )
            if selector == oc.digest(depth.SIGNATURE.encode())[:8]:
                self.calls.append((method, params))
                words = [int(data[i : i + 64], 16) for i in range(10, len(data), 64)]
                z, amount = bool(words[6]), words[7]
                price = Fraction(self.sqrt**2, 2**192)
                out = int(
                    amount
                    * (price if z else 1 / price)
                    * Fraction(999500, 1000000)
                    * (1 - self.impact)
                )
                return encoded(out, 150000)
            if selector == oc.digest(shadow.ALLOC.encode())[:8]:
                self.calls.append((method, params))
                if self.simulation_reverts:
                    raise ValueError("execution reverted with private-looking payload")
                return "0x"
        # Base fixture enforces state hash pinning; bind its expected hash to safe.
        self.head["hash"] = "0x" + format(10000, "064x")
        return super().__call__(method, params)


OPERATOR = "0x" + "4" * 40




if __name__ == "__main__":
    unittest.main()
