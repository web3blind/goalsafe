"""Pure economic decisions: synthetic snapshots, no transport or wallet."""

import unittest
from dataclasses import replace
from decimal import ROUND_UP, Inexact, localcontext
from decimal import Decimal as D

import decision as d
from valuation import principal_amounts

HASH = "0x" + "a" * 64


def inputs():
    assets = {}
    for symbol, units, price, decimals in (
        ("ETH", "0.01", "2000", 18),
        ("USDC", "30", "1", 6),
        ("cbBTC", "0.0002", "100000", 8),
    ):
        assets[symbol] = {
            "free_raw": str(int(D(units) * 10**decimals)),
            "lp_principal_raw": "0",
            "price_usd": price,
            "oracle": {"usable": True},
        }
    valuation = {
        "chain_id": 8453,
        "block_hash": HASH,
        "block_timestamp": 1000,
        "status": "complete",
        "principal_usd": "70",
        "assets": assets,
        "open_position_count": 0,
        "positions": [],
        "sequencer": {"passes": True},
    }
    inventory = {
        "chain_id": 8453,
        "block_hash": HASH,
        "block_timestamp": 1000,
        "open_position_count": 0,
        "positions": [],
    }
    policy = d.Policy(
        max_age_seconds=120,
        reserve_fraction=D(".2"),
        reserve_move_multiplier=D(2),
        max_total_lp_usd=D(50),
        max_position_usd=D(20),
        min_position_usd=D(2),
        max_volatile_fraction=D(".95"),
        max_depth_fraction=D(".01"),
        min_half_width_ticks=100,
        max_half_width_ticks=1000,
        range_multiplier=D(2),
        horizon_days=D(3),
        cost_multiple=D(2),
        max_operation_cost_usd=D(".01"),
        max_spot_deviation=D(".01"),
        cooldown_seconds=3600,
        outside_confirmations=2,
    )
    # ETH/USDC raw ratio = 2000 * 10**(6-18).
    tick = -200312
    pool = d.Pool(
        pool_id="eth",
        token0="ETH",
        token1="USDC",
        block_hash=HASH,
        tick=tick,
        sqrt_price_x96=d.sqrt_at_tick(tick),
        tick_spacing=10,
        observed_ticks=(tick - 40, tick - 20, tick),
        verified=True,
        authorized=True,
        blocked=False,
        depth_usd=D(10000),
        fee_yield_per_day=D(".001"),
        operation_cost_usd=D(".005"),
    )
    return valuation, inventory, [pool], policy


def with_position():
    v, inv, pools, policy = inputs()
    p = pools[0]
    inv["positions"] = [
        {
            "salt": "s1",
            "pool_id": p.pool_id,
            "tick_lower": p.tick - 100,
            "tick_upper": p.tick + 100,
            "current_tick": p.tick,
            "liquidity": "100",
            "opened_at": 1,
        }
    ]
    inv["open_position_count"] = v["open_position_count"] = 1
    v["positions"] = [
        {
            "salt": "s1",
            "pool_id": p.pool_id,
            "status": "valued_principal",
            "symbols": ["ETH", "USDC"],
            "principal_raw": ["0", "5000000"],
            "principal_usd": "5",
        }
    ]
    v["assets"]["USDC"]["free_raw"] = "25000000"
    v["assets"]["USDC"]["lp_principal_raw"] = "5000000"
    return v, inv, pools, replace(policy, cooldown_seconds=100)




if __name__ == "__main__":
    unittest.main()
