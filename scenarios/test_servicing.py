"""Offline synthetic LP servicing contracts; no keys, RPC or execution."""

import copy
import unittest
from dataclasses import replace
from decimal import Context, localcontext
from decimal import Decimal as D

import decision
import inventory
import servicing
import valuation
from test_decision import inputs

MANAGER = "0x" + "1" * 40
OPERATOR = "0x" + "2" * 40
SALT = "0x" + "3" * 64
NOW = 10000


def fixture(*, outside=True, one_sided=False) -> dict:
    v, inv, pools, policy = inputs()
    pool = pools[0]
    key_words = (
        int(valuation.TOKENS["ETH"], 16),
        int(valuation.TOKENS["USDC"], 16),
        3000,
        10,
        0,
    )
    pid = "0x" + inventory.oc.digest(b"".join(n.to_bytes(32, "big") for n in key_words))
    pool = replace(pool, pool_id=pid)
    pools = [pool]
    lower = (pool.tick // 10 - (40 if outside else 10)) * 10
    upper = lower + 200
    pos = {
        "salt": SALT,
        "pool_id": pool.pool_id,
        "currency0": valuation.TOKENS["ETH"],
        "currency1": valuation.TOKENS["USDC"],
        "fee": 3000,
        "tick_spacing": 10,
        "hooks": inventory.oc.ZERO,
        "tick_lower": lower,
        "tick_upper": upper,
        "liquidity": str(10**13),
        "opened_at": 100,
        "current_tick": pool.tick,
    }
    # Position is the post-state of an atomic swap+mint; no opening logs needed.
    raw = valuation.principal_amounts(10**13, lower, upper, pool.sqrt_price_x96)
    with localcontext(Context(prec=200)):
        value = sum(
            D(n) * D(v["assets"][s]["price_usd"]) / 10 ** decision.DECIMALS[s]
            for n, s in zip(raw, ("ETH", "USDC"))
        )
        for s, n in zip(("ETH", "USDC"), raw):
            v["assets"][s]["lp_principal_raw"] = str(n)
        if one_sided:
            v["assets"]["ETH"]["free_raw"] = "0"
        v["principal_usd"] = str(
            sum(
                (D(a["free_raw"]) + D(a["lp_principal_raw"]))
                * D(a["price_usd"])
                / 10 ** decision.DECIMALS[s]
                for s, a in v["assets"].items()
            )
        )
    v.update(
        block=500,
        block_timestamp=NOW,
        open_position_count=1,
        positions=[
            {
                "salt": SALT,
                "pool_id": pool.pool_id,
                "status": "valued_principal",
                "symbols": ["ETH", "USDC"],
                "principal_raw": list(map(str, raw)),
                "principal_usd": str(value),
                "sqrt_price_x96": str(pool.sqrt_price_x96),
            }
        ],
    )
    inv.update(status="complete", block=500, open_position_count=1, positions=[pos])
    history = {
        "manager": MANAGER,
        "operator": OPERATOR,
        "inventory": inv,
        "valuation": v,
        "pools": pools,
        "policy": policy,
        "last_run_at": None,
        "risk_stop": False,
        "positions": {
            SALT: {
                "opened_at": 100,
                "last_action_at": 100,
                "observations": [
                    {
                        "block": 499,
                        "block_hash": "0x" + "b" * 64,
                        "timestamp": NOW - 60,
                        "tick": pool.tick,
                    },
                    {
                        "block": 500,
                        "block_hash": v["block_hash"],
                        "timestamp": NOW,
                        "tick": pool.tick,
                    },
                ],
            }
        },
    }
    return history


def prepare(h, now=NOW):
    return servicing.prepare(MANAGER, OPERATOR, now=now, history=h)




if __name__ == "__main__":
    unittest.main()
