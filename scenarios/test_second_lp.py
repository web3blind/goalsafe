"""Synthetic two-pool integrated admission. No real signing or broadcast."""

import copy
import unittest
from decimal import Decimal as D
from fractions import Fraction

import controller
import depth
import inventory
import mandate
import oracle_check as oc
import reconciliation as rec
import valuation
from test_controller import ControllerRPC
from test_entry import MANAGER, OPERATOR, EntryRPC
from test_mandate import trusted_report
from test_valuation import encoded


class DualRPC(ControllerRPC):
    def __init__(self):
        super().__init__()
        self.btc = EntryRPC("USDC/cbBTC")
        self.btc.free = self.free
        self.prices["cbBTC"] = self.btc.prices["cbBTC"]
        self.btc.prices = self.prices
        self.rows = []
        self.liquidity_ratio = Fraction(1)
        self.unknown_history = False
        self.eth_history_delta = self.btc_history_delta = 0
        self.bad_depth = False
        self.pools = []
        for r in (self, self.btc):
            pid = "0x" + oc.digest(depth.abi(*r.key))
            self.pools.append(
                {
                    "pool_id": pid,
                    "pair": r.pair,
                    "key": r.key,
                    "fee": 500,
                    "tick_spacing": 10,
                }
            )

    def seed(self, usd=10):
        p = self.pools[0]
        lo, hi = (self.tick - 600) // 10 * 10, (self.tick + 600) // 10 * 10
        amounts = valuation.principal_amounts(10**12, lo, hi, self.sqrt)
        value = sum(
            D(n) * D(self.prices[s]) / 10 ** valuation.DECIMALS[s]
            for n, s in zip(amounts, ("ETH", "USDC"))
        )
        liquidity = int(D(usd) / value * 10**12)
        self.rows = [
            {
                "salt": "0x" + format(7, "064x"),
                "pool_id": p["pool_id"],
                "currency0": oc.ZERO,
                "currency1": rec.USDC,
                "fee": 500,
                "tick_spacing": 10,
                "hooks": oc.ZERO,
                "tick_lower": lo,
                "tick_upper": hi,
                "liquidity": str(liquidity),
                "opened_at": 1000,
            }
        ]
        raw = valuation.principal_amounts(liquidity, lo, hi, self.sqrt)
        actual = sum(
            D(n) * D(self.prices[s]) / 10 ** valuation.DECIMALS[s]
            for n, s in zip(raw, ("ETH", "USDC"))
        )
        self.free["USDC"] = int((D(50) - actual) * 10**6)

    def __call__(self, method, params):
        if method == "eth_call":
            data = params[0]["data"]
            selector = data[2:10]
            arg = int(data[10:] or "0", 16)
            if selector == oc.digest(b"poolCount()")[:8]:
                return encoded(2)
            if selector == oc.digest(b"pools(uint256)")[:8]:
                return encoded(*self.pools[arg]["key"])
            if selector == oc.digest(b"openPositionCount()")[:8]:
                return encoded(len(self.rows))
            if selector == oc.digest(b"openSalts(uint256)")[:8]:
                return encoded(int(self.rows[arg]["salt"], 16))
            if selector == oc.digest(b"positionOf(bytes32)")[:8]:
                row = next(r for r in self.rows if int(r["salt"], 16) == arg)
                fields = (
                    "currency0",
                    "currency1",
                    "fee",
                    "tick_spacing",
                    "hooks",
                    "tick_lower",
                    "tick_upper",
                    "liquidity",
                    "opened_at",
                )
                return encoded(
                    *(
                        int(row[k], 16)
                        if isinstance(row[k], str) and row[k].startswith("0x")
                        else int(row[k])
                        for k in fields
                    )
                )
            if selector == oc.digest(b"extsload(bytes32)")[:8]:
                for r, pool in zip((self, self.btc), self.pools):
                    slot = int(
                        oc.digest(
                            bytes.fromhex(pool["pool_id"][2:]) + (6).to_bytes(32, "big")
                        ),
                        16,
                    )
                    if arg == slot:
                        return encoded(
                            r.sqrt | ((r.tick % 2**24) << 160) | (500 << 208)
                        )
            if selector == oc.digest(b"extsload(bytes32,uint256)")[:8]:
                for r, pool in zip((self, self.btc), self.pools):
                    if data == depth.state_data(pool):
                        historical = params[-1] != {
                            "blockHash": "0x" + format(10000, "064x"),
                            "requireCanonical": True,
                        }
                        if historical and self.unknown_history:
                            raise ValueError("history unavailable")
                        liq = (
                            10**24 if historical else int(10**24 * self.liquidity_ratio)
                        )
                        delta = (
                            self.eth_history_delta
                            if r is self
                            else self.btc_history_delta
                        )
                        tick = r.tick + delta if historical else r.tick
                        sqrt = valuation.sqrt_at_tick(tick)
                        return encoded(
                            32,
                            4,
                            sqrt | ((tick % 2**24) << 160) | (500 << 208),
                            0,
                            0,
                            liq,
                        )
            if selector == oc.digest(depth.SIGNATURE.encode())[:8]:
                words = [int(data[i : i + 64], 16) for i in range(10, len(data), 64)]
                if words[1:6] == self.btc.key:
                    if self.bad_depth and words[6] == 0:
                        return encoded(0, 100000)
                    return self.btc(method, params)
        return super().__call__(method, params)


class ServiceDualRPC(DualRPC):
    helper_code = "0x60006000f3"

    def __init__(self):
        super().__init__()
        self.bad_sibling = False

    def __call__(self, method, params):
        import service_provider as sp

        # Hash-pinned identical requests must have identical replies. Separate
        # feed identities replace FixtureRPC's history-dependent shared address,
        # which is not a valid immutable RPC fixture under the speed read cache.
        if method == 'eth_call':
            feeds={s:'0x'+format(int('3'*40,16)+i,'040x') for i,s in enumerate(valuation.TOKENS)}
            call=params[0]
            if call['data'][:10]==sp.data('feeds(address)')[:10]:
                asset=int(call['data'][10:],16)
                symbol=next(s for s,a in valuation.TOKENS.items() if int(a,16)==asset)
                return encoded(0 if self.unconfigured else int(feeds[symbol],16),100,8,valuation.DECIMALS[symbol])
            if call['data']==sp.data('latestRoundData()') and call['to'] in feeds.values() and not self.sequencer_down:
                symbol=next(s for s,a in feeds.items() if a==call['to'])
                return encoded(10,self.prices[symbol]*10**8,9800,9800 if self.stale else 9990,9 if self.incomplete_round else 10)
        if method == "eth_getCode" and params[0] == sp.MULTICALL:
            return self.helper_code
        if (
            method == "eth_call"
            and params[0]["data"][:10] == sp.data("getEthBalance(address)")[:10]
        ):
            return encoded(self.free["ETH"])
        if (
            method == "eth_call"
            and params[0]["data"][:10] == sp.data("extsload(bytes32,uint256)")[:10]
            and int(params[0]["data"][-64:], 16) != 4
        ):
            raise ValueError("synthetic forecast absent")
        if method == "eth_simulateV1":
            calls = params[0]["blockStateCalls"][0]["calls"]
            balances = {a: self.free[s] for s, a in valuation.TOKENS.items()}
            salt = "0x" + calls[0]["data"][10:74]
            row = next(r for r in self.rows if r["salt"] == salt)
            balances[row["currency0"]] += 100000
            balances[row["currency1"]] += 100
            answers = [{"status": "0x1", "gasUsed": hex(150000), "returnData": "0x"}]
            for call in calls[1:]:
                if call["data"][:10] == sp.data("balanceOf(address)")[:10]:
                    result = encoded(balances[call["to"]])
                elif call["data"][:10] == sp.data("getEthBalance(address)")[:10]:
                    result = encoded(balances[oc.ZERO])
                else:
                    result = self("eth_call", [call, params[1]])
                    if self.bad_sibling and call["data"] == sp.data(
                        "positionOf(bytes32)", int(self.rows[0]["salt"], 16)
                    ):
                        result = result[:-64] + format(999, "064x")
                answers.append(
                    {"status": "0x1", "gasUsed": "0x100", "returnData": result}
                )
            return [
                {
                    "parentHash": "0x" + format(10000, "064x"),
                    "number": hex(10001),
                    "timestamp": hex(10001),
                    "calls": answers,
                }
            ]
        return super().__call__(method, params)


class SecondLPTests(unittest.TestCase):
    def candidate(self, rpc):
        return controller._planner(rpc).prepare(MANAGER, OPERATOR, now=10001, live=True)

    def approve(self, rpc, candidate):
        return mandate.open_check(rpc=rpc, risk_report_provider=trusted_report)(
            candidate, manager=MANAGER, operator=OPERATOR, now=10001
        )
