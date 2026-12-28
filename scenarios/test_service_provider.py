"""Offline production provider acceptance: full ABI reads and stateful RPC.

Synthetic chain transport, not a mock evidence dictionary. No real address, key,
network, signing or broadcast. Simulation changes state only in its local copy.
"""

import unittest
from copy import deepcopy
from dataclasses import replace
from decimal import Decimal as D
from unittest.mock import patch

import entry
import inventory
import oracle_check as oc
import reconciliation as rec
import service_mandate
import service_provider as sp
import servicing
import valuation

MANAGER = "0x" + "1" * 40
OPERATOR = "0x" + "2" * 40
OWNER = "0x" + "3" * 40
SALT = "0x" + format(7, "064x")
NOW = 100000
HELPER_CODE = "0x60006000f3"  # Deliberately synthetic bytecode pin for this chain only.


def encoded(*numbers):
    return "0x" + "".join(format(n % 2**256, "064x") for n in numbers)


class Transport:
    depth_factor = 10000

    def __init__(self):
        self.calls = []
        self.tick = int((D(2000) * D(10) ** -12).ln() / D("1.0001").ln())
        self.sqrt = valuation.sqrt_at_tick(self.tick)
        self.low = self.tick // 60 * 60 - 600
        self.high = self.low + 1200
        self.position = [
            0,
            int(rec.USDC, 16),
            3000,
            60,
            0,
            self.low,
            self.high,
            10**12,
            NOW - 7200,
        ]
        self.free = {
            oc.ZERO: 10**15,
            rec.USDC: 10**7,
            valuation.TOKENS["cbBTC"]: 0,
            valuation.TOKENS["USDT"]: 0,
        }
        self.proceeds = (10**12, 100000)
        self.mutate = None
        self.reorg = False
        self.bad_helper = False
        self.bad_fees = False
        self.sim_failure = False
        self.chain = 8453
        self.gas = 200000
        self.current = self.safe_number = 10000
        self.growth_per_block = 0
        self.global_growth_per_block = 0
        self.protocol_fee_bps = 1000
        self.boundaries_initialized = True
        self.missing_growth = False
        self.history_tick_delta = 0
        self.growth_at = None
        self.base_fee = 2

    def head(self, number=None):
        number = self.current if number is None else number
        return {
            "number": hex(number),
            "hash": "0x" + format(number, "064x"),
            "timestamp": hex(NOW - (10000 - number) * 2),
            "baseFeePerGas": hex(self.base_fee),
        }

    def __call__(self, method, params):
        self.calls.append((method, deepcopy(params)))
        if method == "eth_getLogs":
            # This synthetic chain has no liquidity modifications in its history.
            query = params[0]
            assert query["address"] == entry.depth.MANAGER
            assert query["topics"] == [
                sp.forecast_ranges.MODIFY,
                "0x" + oc.digest(entry.depth.abi(*self.position[:5])),
            ]
            assert 0 < int(query["fromBlock"], 16) <= int(query["toBlock"], 16)
            return []
        if method == "eth_chainId":
            return hex(self.chain)
        if method == "eth_getBlockByNumber":
            head = self.head(
                self.safe_number if params[0] == "safe" else int(params[0], 16)
            )
            if self.reorg and any(m == "eth_simulateV1" for m, _ in self.calls):
                head["hash"] = "0x" + "f" * 64
            return head
        if method == "eth_simulateV1":
            return self.simulate(params)
        if method == "eth_maxPriorityFeePerGas":
            return "0x1"
        if method == "eth_estimateGas":
            assert params[1] == {
                "blockHash": self.head()["hash"],
                "requireCanonical": True,
            }
            assert set(params[0]) == {"from", "to", "data"}
            return hex(self.gas)
        if method in {"eth_getCode", "eth_call", "eth_getBalance"}:
            pin = params[-1]
            assert (
                isinstance(pin, dict)
                and pin["requireCanonical"] is True
                or (
                    method in {"eth_getBalance", "eth_call"}
                    and pin == self.head()["number"]
                )
            )
        if method == "eth_getCode":
            if params[0] == MANAGER:
                return inventory.CLONE_CODE
            if params[0] == sp.MULTICALL:
                return "0x00" if self.bad_helper else HELPER_CODE
            return "0x01"
        if method == "eth_getBalance":
            return hex(self.free[oc.ZERO] if params[0] == MANAGER else 10**15)
        if method == "eth_call":
            return self.view(params[0], params[1], self.position, self.free)
        raise AssertionError("unexpected/non-read RPC " + method)

    def view(self, call, pin, position, free):
        selector = call["data"][:10]
        args = [
            int(call["data"][i : i + 64], 16) for i in range(10, len(call["data"]), 64)
        ]
        target = call["to"]
        signatures = {
            "TOKEN_ID()": [1],
            "ownerOf(uint256)": [int(OWNER, 16)],
            "getApproved(uint256)": [0],
            "operatorCount()": [1],
            "operatorList(uint256)": [int(OPERATOR, 16)],
            "operators(address)": [1],
            "isApprovedForAll(address,address)": [0],
            "priceOracle()": [int(entry.shadow.ORACLE, 16)],
            "POOL_MANAGER()": [int(inventory.POOL_MANAGER, 16)],
            "poolCount()": [1],
            "pools(uint256)": self.position[:5],
            "ORACLE_TYPE()": [3001],
            "openPositionCount()": [1],
            "openSalts(uint256)": [7],
            "positionOf(bytes32)": position,
            "sequencerUptimeFeed()": [0],
            "feedBounds(address)": [0, 0],
            "getEthBalance(address)": [free[oc.ZERO]],
        }
        if selector in {
            sp.data("claimFees(bytes32)")[:10],
            sp.data(
                "recenter((bytes32,int24,int24,bool,uint256,uint160,uint256,uint128))"
            )[:10],
        }:
            return "0x"  # Isolated eth_call success only, never post-state proof.
        if selector == sp.data("balanceOf(address)")[:10]:
            return encoded(free[target])
        if selector == sp.data("decimals()")[:10]:
            symbol = next((s for s, a in valuation.TOKENS.items() if a == target), None)
            return encoded(valuation.DECIMALS[symbol] if symbol else 8)
        if selector == sp.data("feeds(address)")[:10]:
            symbol = next(
                s for s, a in valuation.TOKENS.items() if int(a, 16) == args[0]
            )
            feed = 0x100 + list(valuation.TOKENS).index(symbol)
            return encoded(feed, 300, 8, valuation.DECIMALS[symbol])
        if selector == sp.data("latestRoundData()")[:10]:
            symbol = list(valuation.TOKENS)[int(target, 16) - 0x100]
            price = {"ETH": 2000, "USDC": 1, "cbBTC": 100000, "USDT": 1}[symbol]
            return encoded(10, price * 10**8, NOW - 20, NOW - 10, 10)
        if selector == sp.data("extsload(bytes32)")[:10]:
            return encoded(self.sqrt | ((self.tick % 2**24) << 160) | (3000 << 208))
        if selector == sp.data("PROTOCOL_FEE_BPS()")[:10]:
            return encoded(self.protocol_fee_bps)
        if selector == sp.data("extsload(bytes32,uint256)")[:10]:
            if args[1] == 4:
                historical = int(pin["blockHash"], 16) < self.current
                tick = self.tick + (self.history_tick_delta if historical else 0)
                sqrt = valuation.sqrt_at_tick(tick)
                return encoded(
                    32, 4, sqrt | ((tick % 2**24) << 160) | (3000 << 208), 0, 0, 10**18
                )
            if self.missing_growth:
                raise ValueError("archive unavailable")
            pool_slot = int(oc.digest(entry.depth.abi(*self.position[:5])), 16)
            pool_slot = int(oc.digest(entry.depth.abi(pool_slot, 6)), 16)
            number = int(pin["blockHash"], 16)
            if args[1] == 1:
                for word in range(
                    ((self.low - 60) // 60) >> 8, (((self.high + 60) // 60) >> 8) + 1
                ):
                    bitmap_slot = int(
                        oc.digest(entry.depth.abi(word % 2**256, pool_slot + 5)), 16
                    )
                    if args[0] == bitmap_slot:
                        bits = sum(
                            1 << ((tick // 60) % 256)
                            for tick in (self.low - 60, self.low, self.high + 60)
                            if self.boundaries_initialized and (tick // 60) >> 8 == word
                        )
                        return encoded(32, 1, bits)
            if args == [pool_slot + 1, 2]:
                inside = (
                    self.growth_at(number)
                    if self.growth_at
                    else self.growth_per_block * number
                )
                return encoded(32, 2, 0, inside + self.global_growth_per_block * number)
            for tick in (self.low - 60, self.low, self.high + 60):
                tick_slot = int(
                    oc.digest(entry.depth.abi(tick % 2**256, pool_slot + 4)), 16
                )
                if args == [tick_slot, 3]:
                    outside = (
                        self.global_growth_per_block * number
                        if tick <= self.tick
                        else 0
                    )
                    return encoded(32, 3, int(self.boundaries_initialized), 0, outside)
            # Other range slots on this synthetic chain are uninitialized, as
            # real empty EVM storage is zero (not a transport assertion).
            if args[1] in (1, 3):
                return encoded(32, args[1], *([0]*args[1]))
            raise AssertionError("unexpected range storage read")
        if selector == sp.data(depth_signature())[:10]:
            # Exact net spot quote, integer-rounded and fee-deducted in both directions.
            direction, amount = args[6], args[7]
            out = (
                amount * self.sqrt**2 // 2**192
                if direction
                else amount * 2**192 // self.sqrt**2
            )
            return encoded(out * 997000 // 1000000 * self.depth_factor // 10000, 100000)
        if selector == sp.data("getL1FeeUpperBound(uint256)")[:10]:
            return encoded(10**15 if self.bad_fees else 1000)
        if selector == sp.data("getOperatorFee(uint256)")[:10]:
            return encoded(args[0] // 100 + 50)
        for sig, result in signatures.items():
            if selector == sp.data(sig)[:10]:
                return encoded(*result)
        raise AssertionError("unexpected ABI selector " + selector)

    def simulate(self, params):
        payload, pin = params
        assert pin == {"blockHash": self.head()["hash"], "requireCanonical": True}
        assert set(payload) == {
            "blockStateCalls",
            "validation",
            "traceTransfers",
            "returnFullTransactions",
        }
        assert (
            payload["validation"]
            is payload["traceTransfers"]
            is payload["returnFullTransactions"]
            is False
        )
        assert len(payload["blockStateCalls"]) == 1
        block = payload["blockStateCalls"][0]
        assert set(block) == {"calls", "blockOverrides"}
        assert block["blockOverrides"] == {
            "time": hex(int(self.head()["timestamp"], 16) + 1)
        }
        calls = block["calls"]
        assert len(calls) == 8
        assert all(c["from"] == OPERATOR and c["value"] == "0x0" for c in calls)
        first = calls[0]
        assert first["to"] == MANAGER
        position, free = self.position[:], self.free.copy()
        if first["data"][:10] == sp.data("claimFees(bytes32)")[:10]:
            assert first["data"] == sp.data("claimFees(bytes32)", 7)
            for a, n in zip(sp.ASSETS, self.proceeds):
                free[a] += n
            # The gross result/event is deliberately much greater than manager's
            # NET balance credit. The provider must never use it as proceeds.
            operation_return = encoded(10**18, 10**8)
        else:
            assert (
                first["data"][:10]
                == sp.data(
                    "recenter((bytes32,int24,int24,bool,uint256,uint160,uint256,uint128))"
                )[:10]
            )
            words = [
                int(first["data"][i : i + 64], 16)
                for i in range(10, len(first["data"]), 64)
            ]
            released = valuation.principal_amounts(
                position[7], position[5], position[6], self.sqrt
            )
            position[5:7] = [inventory.narrow_signed(n, 24) for n in words[1:3]]
            position[7] = words[-1]
            minted = valuation.principal_amounts(
                position[7], position[5], position[6], self.sqrt
            )
            for i, asset in enumerate(sp.ASSETS[:2]):
                free[asset] += released[i] - minted[i] + self.proceeds[i]
            operation_return = encoded(position[7])
        outcomes = [
            {
                "status": "0x0" if self.sim_failure else "0x1",
                "gasUsed": hex(self.gas),
                "returnData": operation_return,
                "logs": [],
            }
        ]
        for call in calls[1:]:
            outcomes.append(
                {
                    "status": "0x1",
                    "gasUsed": "0x1000",
                    "returnData": self.view(call, pin, position, free),
                    "logs": [],
                }
            )
        result = [
            {
                "number": hex(self.current + 1),
                "parentHash": self.head()["hash"],
                "timestamp": hex(int(self.head()["timestamp"], 16) + 1),
                "calls": outcomes,
            }
        ]
        if self.mutate:
            self.mutate(result)
        return result


def depth_signature():
    return "quoteExactInputSingle(((address,address,uint24,int24,address),bool,uint128,bytes))"


class TestServiceProvider(unittest.TestCase):
    def setUp(self):
        self.rpc = Transport()
        self.addCleanup(patch.stopall)
        patch.object(
            sp, "MULTICALL_CODE_HASH", oc.digest(bytes.fromhex(HELPER_CODE[2:]))
        ).start()
        self.provider = sp.ServiceProvider(
            MANAGER, OPERATOR, rpc=self.rpc, clock=lambda: NOW
        )
        self.addCleanup(self.provider.close)

    def collect(self, **kwargs):
        return self.provider(
            manager=MANAGER, operator=OPERATOR, head=self.rpc.head(), now=NOW, **kwargs
        )












    def recenter_call(self):
        inv, _ = service_mandate.snapshot(
            self.rpc, controller_planner(self.rpc), MANAGER, OPERATOR, self.rpc.head()
        )
        plan = servicing.maintenance.build_recenter(
            servicing._context(MANAGER, OPERATOR, inv),
            servicing._position(inv["positions"][0]),
            salt=SALT,
            new_tick_lower=self.rpc.low,
            new_tick_upper=self.rpc.high + 60,
            zero_for_one=False,
            swap_amount_in=0,
            swap_price_limit=0,
            min_amount_out=0,
            min_liquidity=2 * 10**12,
        )
        return servicing.maintenance.build_call(plan)["data"]

    def assert_legacy_refused(self, call):
        inv, _ = service_mandate.snapshot(
            self.rpc, controller_planner(self.rpc), MANAGER, OPERATOR, self.rpc.head())
        with self.assertRaisesRegex(ValueError, 'unbounded legacy remint prohibited'):
            service_mandate.decode({'action': 'RECENTER', 'calldata': call, 'principal': 0},
                                  inv, MANAGER, OPERATOR)
        before = sum(m == 'eth_simulateV1' for m, _ in self.rpc.calls)
        e = self.collect(calldata=call)
        self.assertEqual(e, {'complete': False, 'reason_codes': ['SERVICE_EVIDENCE_UNAVAILABLE']})
        self.assertEqual(sum(m == 'eth_simulateV1' for m, _ in self.rpc.calls), before)






        # The existing legacy rejection is earlier/stronger than a loss check.
        # Capped retained-fee attribution is exercised separately in dual497.








def controller_planner(rpc):
    import controller

    return controller._planner(rpc)
