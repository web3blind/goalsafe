"""Synthetic fixtures adapted from the prior bounded research; no I/O at import."""

import json
import unittest
from copy import deepcopy
from dataclasses import replace
from decimal import Context, localcontext
from decimal import Decimal as D
from types import SimpleNamespace
from unittest.mock import patch

import ai_choice
import ai_client
import decision
import depth
import entry
import inventory
import oracle_check as oc
import recenter_swap as rs
import reconciliation as rec
import service_execution
import service_mandate as sm
import service_provider as sp
import service_reconciliation as sr
import servicing
import valuation
from test_mandate import trusted_report
from test_service_provider import (
    HELPER_CODE,
    Transport,
    controller_planner,
    depth_signature,
)
from test_service_provider import MANAGER as PMANAGER
from test_service_provider import NOW as PROVIDER_NOW
from test_service_provider import OPERATOR as POPERATOR
from test_service_provider import SALT as PSALT
from test_servicing import MANAGER, NOW, OPERATOR, SALT, fixture
from test_valuation import encoded


import capped_recenter as cr


class Case:
    def __init__(self, btc=False):
        self.h = fixture(one_sided=True)
        v, inv = self.h["valuation"], self.h["inventory"]
        row = inv["positions"][0]
        symbols = ("USDC", "cbBTC") if btc else ("ETH", "USDC")
        tick = int((D(".001") if btc else D("2e-9")).ln() / D("1.0001").ln())
        sqrt = valuation.sqrt_at_tick(tick)
        lo = (tick // 10 + 20) * 10 if btc else (tick // 10 - 40) * 10
        row.update(
            currency0=valuation.TOKENS[symbols[0]],
            currency1=valuation.TOKENS[symbols[1]],
            fee=500,
            current_tick=tick,
            tick_lower=lo,
            tick_upper=lo + 200,
        )
        pid = "0x" + oc.digest(
            depth.abi(int(row["currency0"], 16), int(row["currency1"], 16), 500, 10, 0)
        )
        row["pool_id"] = pid
        for a in v["assets"].values():
            a["free_raw"] = a["lp_principal_raw"] = "0"
        v["assets"]["USDC"]["free_raw"] = "30000000"
        raw = valuation.principal_amounts(10**12, lo, lo + 200, sqrt)
        price = [
            D(v["assets"][s]["price_usd"]) / 10 ** valuation.DECIMALS[s]
            for s in symbols
        ]
        unit = sum(D(n) * p for n, p in zip(raw, price))
        row["liquidity"] = str(int(D(10) / unit * 10**12))
        raw = valuation.principal_amounts(int(row["liquidity"]), lo, lo + 200, sqrt)
        old_value = sum(D(n) * p for n, p in zip(raw, price))
        for s, n in zip(symbols, raw):
            v["assets"][s]["lp_principal_raw"] = str(n)
        v["positions"][0].update(
            pool_id=pid,
            symbols=list(symbols),
            principal_raw=list(map(str, raw)),
            principal_usd=str(old_value),
            sqrt_price_x96=str(sqrt),
        )
        v["principal_usd"] = str(D(30) + old_value)
        pool = replace(
            self.h["pools"][0],
            pool_id=pid,
            token0=symbols[0],
            token1=symbols[1],
            tick=tick,
            sqrt_price_x96=sqrt,
            observed_ticks=(tick - 1, tick, tick),
            operation_cost_usd=D(".0001"),
            fee_yield_per_day=D(".01"),
        )
        self.h["pools"] = [pool]
        self.h["policy"] = entry.POLICY
        for obs in self.h["positions"][SALT]["observations"]:
            obs["tick"] = tick
        self.head = {
            "number": hex(v["block"]),
            "hash": v["block_hash"],
            "timestamp": hex(NOW),
            "baseFeePerGas": "0x2",
        }
        key = [int(row["currency0"], 16), int(row["currency1"], 16), 500, 10, 0]
        self.pool = dict(row, key=key, pair="/".join(symbols))
        self.state = {
            "tick": tick,
            "sqrt_price_x96": str(sqrt),
            "lp_fee": 500,
            "protocol_fee": 0,
            "active_liquidity": str(10**18),
            "initialized": True,
        }
        self.calls = []
        self.read = SimpleNamespace(
            _pools=lambda *a: [self.pool],
            _state=lambda *a: deepcopy(self.state),
            _quote=self.quote,
            _view=lambda *a: [1],
            _permissions=lambda *a: True,
        )
        self.row, self.v, self.inv, self.symbols = row, v, inv, symbols

    def quote(self, pool, state, direction, amount, pin, **kwargs):
        self.calls.append((direction, amount, deepcopy(pin), kwargs))
        x = int(state["sqrt_price_x96"])
        return (
            (amount * x * x // 2**192 if direction else amount * 2**192 // (x * x))
            * 999500
            // 1000000
        )

    def candidate(self, amount=3_000_000):
        return rs.prepare(
            MANAGER,
            OPERATOR,
            now=NOW,
            history=self.h,
            salt=SALT,
            amount=amount,
            read=self.read,
            head=self.head,
        )

    def evidence(self, candidate):
        plan = sm.decode(candidate, self.inv, MANAGER, OPERATOR)
        lo, hi, direction, amount, _limit, _minimum, cap0, cap1, floor = plan.params
        out = self.quote(
            self.pool, self.state, direction, amount, entry._pin(self.head)
        )
        sqrt = int(self.state["sqrt_price_x96"]) + (-1 if direction else 1)
        tick = self.state["tick"] - (1 if direction else 0)
        state = dict(self.state, sqrt_price_x96=str(sqrt), tick=tick)
        new = dict(
            self.row,
            tick_lower=lo,
            tick_upper=hi,
            liquidity=str(floor),
            current_tick=tick,
            opened_at=NOW + 1,
        )
        before = sm._balances(self.v)
        before[valuation.TOKENS["USDT"]] = 0
        after = deepcopy(before)
        minted = valuation.principal_amounts(floor, lo, hi, sqrt)
        released = list(map(int, self.v["positions"][0]["principal_raw"]))
        retained = {self.row["currency0"]: 0, self.row["currency1"]: 0}
        for i, s in enumerate(self.symbols):
            a = valuation.TOKENS[s]
            after[a] += released[i] - minted[i] + (-amount if s == "USDC" else out)
        account = "0x" + format(int(MANAGER, 16), "064x")
        deltas = (-amount, out) if direction else (out, -amount)
        log = {
            "address": inventory.POOL_MANAGER,
            "topics": [rs.SWAP, self.row["pool_id"], account],
            "data": encoded(*deltas, sqrt, 10**18, tick, 500),
        }
        total = rs.cost_bound(amount, plan.params[5],
                              (self.row["currency0"], self.row["currency1"]), self.v, D(".0001"))
        e = {
            "chain_id": 8453,
            "manager": MANAGER,
            "operator": OPERATOR,
            "block_hash": self.head["hash"],
            "checked_at": NOW,
            "expires_at": NOW + 60,
            "complete": True,
            "risk_stop": False,
            "policy": entry.POLICY,
            "pools": [replace(self.h["pools"][0], operation_cost_usd=total)],
            "claims": {},
            "total_cost_upper_usd": total,
            "gas_cost_upper_usd": D(".0001"),
            "retained_fees_raw": retained,
            "simulation": {
                "source": "pinned_stateful_simulation",
                "success": True,
                "manager": MANAGER,
                "operator": OPERATOR,
                "block_hash": self.head["hash"],
                "calldata": candidate["calldata"],
                "positions": [new],
                "balances": after,
                "simulated_block": hex(self.v["block"] + 1),
                "simulated_timestamp": hex(NOW + 1),
                "open_salts": [SALT],
                "logs": [log],
                "pool_poststate": state,
            },
        }
        return plan, e



class SwapTransport(Transport):
    """Full public ABI provider fixture, never a constructed evidence report."""

    def __init__(self, btc):
        super().__init__()
        self.btc = btc
        self.tick = int((D(".001") if btc else D("2e-9")).ln() / D("1.0001").ln())
        self.sqrt = valuation.sqrt_at_tick(self.tick)
        self.low = self.tick // 60 * 60 - 600
        self.high = self.low + 1200
        self.position[:5] = (
            [int(rec.USDC, 16), int(valuation.TOKENS["cbBTC"], 16), 500, 60, 0]
            if btc
            else [0, int(rec.USDC, 16), 500, 60, 0]
        )
        lo = self.high + 600 if btc else self.low - 1200
        self.position[5:7] = [lo, lo + 600]
        raw = valuation.principal_amounts(10**12, lo, lo + 600, self.sqrt)
        dollars = (
            [D(1) / 10**6, D(100000) / 10**8]
            if btc
            else [D(2000) / 10**18, D(1) / 10**6]
        )
        self.position[7] = int(
            D(10) / sum(D(n) * p for n, p in zip(raw, dollars)) * 10**12
        )
        self.free.update({a: 0 for a in self.free})
        self.free[rec.USDC] = 30_000_000
        self.proceeds = (0, 0)
        reference = valuation.principal_amounts(
            10**12, self.low, self.high + 60, self.sqrt
        )
        capital = sum(D(n) * p for n, p in zip(reference, dollars))
        raw_per_hour = capital * D(".02") / 24 / dollars[1] / D(".9")
        self.growth_per_block = int(D(2**128) * raw_per_hour / (10**12 * 1800))

    def view(self, call, pin, position, free):
        selector = call["data"][:10]
        if selector == cr.SELECTOR:
            return "0x"
        if selector == sp.data(entry.shadow.CHECK)[:10]:
            return encoded(1)
        if selector == sp.data("extsload(bytes32)")[:10]:
            return encoded(self.sqrt | ((self.tick % 2**24) << 160) | (500 << 208))
        if (
            selector == sp.data("extsload(bytes32,uint256)")[:10]
            and int(call["data"][-64:], 16) == 4
        ):
            return encoded(
                32,
                4,
                self.sqrt | ((self.tick % 2**24) << 160) | (500 << 208),
                0,
                0,
                10**18,
            )
        if selector == sp.data(depth_signature())[:10]:
            args = [
                int(call["data"][i : i + 64], 16)
                for i in range(10, len(call["data"]), 64)
            ]
            direction, amount = args[6:8]
            out = (
                amount * self.sqrt**2 // 2**192
                if direction
                else amount * 2**192 // self.sqrt**2
            )
            return encoded(out * 999500 // 1000000, 100000)
        return super().view(call, pin, position, free)

    def simulate(self, params):
        payload, pin = params
        calls = payload["blockStateCalls"][0]["calls"]
        data = calls[0]["data"]
        is_swap = cr.is_call(data)
        if not is_swap:
            # CLAIM must credit the actual pair (also USDC/cbBTC), not ETH/USDC.
            if data != sp.data("claimFees(bytes32)", int(PSALT, 16)):
                return super().simulate(params)
            position, free = self.position[:], self.free.copy()
            pair = [oc.as_address(n) for n in self.position[:2]]
            for a,n in zip(pair,self.proceeds):
                free[a] += n
            results = [{"status": "0x1", "gasUsed": hex(self.gas),
                        "returnData": encoded(*self.proceeds), "logs": []}]
            for call in calls[1:]:
                results.append({"status": "0x1", "gasUsed": "0x1000",
                                "returnData": self.view(call,pin,position,free), "logs": []})
            return [{"parentHash": self.head()["hash"], "number": hex(self.current+1),
                     "timestamp": hex(int(self.head()["timestamp"],16)+1), "calls": results}]
        words = [int(data[i : i + 64], 16) for i in range(10, len(data), 64)]
        assert words[0] == words[3] == int(PSALT,16)
        assert words[1] == self.position[7]
        assert words[2] == int("0x"+oc.digest(depth.abi(*self.position[:5])),16)
        direction = bool(words[6])
        amount = words[7]
        out = (
            (
                amount * self.sqrt**2 // 2**192
                if direction
                else amount * 2**192 // self.sqrt**2
            )
            * 999500
            // 1000000
        )
        prior_sqrt, prior_tick = self.sqrt, self.tick
        sqrt = self.sqrt + (-1 if direction else 1)
        tick = self.tick - (1 if sqrt < valuation.sqrt_at_tick(self.tick) else 0)
        position = self.position[:]
        position[5:7] = [inventory.narrow_signed(words[4], 24),
                         inventory.narrow_signed(words[5], 24)]
        released = valuation.principal_amounts(
            self.position[7], *self.position[5:7], prior_sqrt
        )
        free = self.free.copy()
        pair = [oc.as_address(n) for n in self.position[:2]]
        for i,a in enumerate(pair):
            free[a] += released[i] + self.proceeds[i] + (-amount if a == rec.USDC else out)
        position[8] = int(self.head()["timestamp"],16)+1
        caps=words[10:12]
        position[7] = entry._liquidity([min(free[a],caps[i]) for i,a in enumerate(pair)], *position[5:7], sqrt)
        assert position[7] >= words[12]
        if getattr(self, "overspend", False):
            position[7] += max(1, position[7]//10)
        minted = decision._amounts(position[7], *position[5:7], sqrt)
        for i,a in enumerate(pair):
            free[a] -= minted[i]
        account = "0x" + format(int(PMANAGER, 16), "064x")
        pid = "0x" + oc.digest(depth.abi(*self.position[:5]))
        log = {
            "address": inventory.POOL_MANAGER,
            "topics": [rs.SWAP, pid, account],
            "data": encoded(
                *((-amount, out) if direction else (out, -amount)),
                sqrt,
                10**18,
                tick,
                500,
            ),
        }
        results = [
            {
                "status": "0x1",
                "gasUsed": hex(self.gas),
                "returnData": "0x",
                "logs": [log],
            }
        ]
        try:
            self.sqrt, self.tick = sqrt, tick
            for call in calls[1:]:
                results.append(
                    {
                        "status": "0x1",
                        "gasUsed": "0x1000",
                        "returnData": self.view(call, pin, position, free),
                        "logs": [],
                    }
                )
        finally:
            self.sqrt, self.tick = prior_sqrt, prior_tick
        return [
            {
                "parentHash": self.head()["hash"],
                "number": hex(self.current + 1),
                "timestamp": hex(int(self.head()["timestamp"], 16) + 1),
                "calls": results,
            }
        ]
