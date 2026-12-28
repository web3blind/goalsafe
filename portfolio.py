"""Validate two primary LPs and share the bounded portfolio marked-capital budget.

The full-range `worst` calculation remains diagnostic, never a 60% veto.
Pool liquidity is compared only against earlier samples of that same pool.
"""

from copy import deepcopy
from decimal import Decimal as D
from fractions import Fraction as F

import decision
import oracle_check as oc
import reconciliation as rec
import valuation


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def risk_base(value):
    """Marks can rise, but neither gains nor extra balances fund more risk."""
    return min(D(value["principal_usd"]), D(50))


def bind(value, inv):
    rows = inv["positions"]
    require(
        inv["status"] == value["status"] == "complete"
        and inv["block_hash"] == value["block_hash"]
        and inv["open_position_count"]
        == value["open_position_count"]
        == len(rows)
        == len(value["positions"])
        and len(rows) <= 2,
        "incomplete primary portfolio",
    )
    prices = {
        s: D(a["price_usd"]) if a["price_usd"] is not None else D(0)
        for s, a in value["assets"].items()
    }
    require(
        decision._accounting_matches(value, inv, prices),
        "portfolio accounting mismatch",
    )
    nav = D(value["principal_usd"])
    require(nav.is_finite() and nav > 0, "invalid portfolio value")
    if not rows:
        require(nav <= 50, "initial funding cap")
    pools, pairs, salts = set(), set(), set()
    valued = {r["salt"]: r for r in value["positions"]}
    for row in rows:
        pair = (row["currency0"], row["currency1"])
        require(
            pair in {(oc.ZERO, rec.USDC), (rec.USDC, valuation.TOKENS["cbBTC"])}
            and row["hooks"] == oc.ZERO
            and row["pool_id"] not in pools
            and pair not in pairs
            and row["salt"] not in salts,
            "duplicate or unsupported primary LP",
        )
        pools.add(row["pool_id"])
        pairs.add(pair)
        salts.add(row["salt"])
        item = valued[row["salt"]]
        require(
            item["pool_id"] == row["pool_id"],
            "existing LP identity",
        )
        raw = valuation.principal_amounts(
            int(row["liquidity"]),
            row["tick_lower"],
            row["tick_upper"],
            int(item["sqrt_price_x96"]),
        )
        require(list(map(str, raw)) == item["principal_raw"], "LP principal mismatch")
    value["_prior_positions"] = deepcopy(rows)
    return rows


def lp(value):
    return sum((D(row["principal_usd"]) for row in value["positions"]), D(0))


def committed(value):
    """Marked LP principal plus idle ETH/cbBTC; idle USDC is available, not spent.

    Recompute principal from geometry so simulated replacements cannot inherit
    stale valuation rows. Fees remain idle and cannot expand the $50 authority.
    """
    require(
        "_prior_positions" in value
        and len(value["_prior_positions"]) == len(value["positions"])
        and {r["salt"] for r in value["_prior_positions"]}
        == {r["salt"] for r in value["positions"]},
        "shared budget requires bound complete positions",
    )
    total = sum(
        (F(int(a["free_raw"])) * F(D(a["price_usd"])) / 10 ** valuation.DECIMALS[s]
         for s, a in value["assets"].items()
         if s in ("ETH", "cbBTC") and int(a["free_raw"])), F(0)
    )
    valued = {r["salt"]: r for r in value["positions"]}
    for row in value.get("_prior_positions", []):
        item = valued[row["salt"]]
        raw = valuation.principal_amounts(
            int(row["liquidity"]), row["tick_lower"], row["tick_upper"],
            int(item["sqrt_price_x96"]),
        )
        for address, amount in zip((row["currency0"], row["currency1"]), raw):
            symbol = next(s for s, a in valuation.TOKENS.items() if a == address)
            total += F(amount) * F(D(value["assets"][symbol]["price_usd"])) / 10 ** valuation.DECIMALS[symbol]
    return total


def free_budget(value):
    """Investment headroom, not a balance and not reserved across alternatives."""
    if any(D(row["principal_usd"]) > 40 for row in value["positions"]):
        return F(0)
    return max(F(0), F(risk_base(value)) - committed(value))


def service_budget(before, after, *, pair_before, pair_after):
    """Normal caps, or strict reduction of every breached limit after marking.

    A valuation breach must remain observable without preventing a bounded
    reduction. It never authorizes fresh OPEN or a larger unaffected pair.
    """
    old, new = committed(before), committed(after)
    cap = F(risk_base(before))
    require(new <= cap or (old > cap and new < old), "shared capital budget")
    require(pair_after <= 40 or (pair_before > 40 and pair_after < pair_before),
            "pair capital budget")


def worst(value):
    total = sum(
        (
            F(int(a["free_raw"])) * F(D(a["price_usd"])) / 10 ** valuation.DECIMALS[s]
            for s, a in value["assets"].items()
            if s in ("ETH", "cbBTC") and int(a["free_raw"])
        ),
        F(0),
    )
    for row in value.get("_prior_positions", []):
        risky = 0 if row["currency0"] == oc.ZERO else 1
        symbol = "ETH" if risky == 0 else "cbBTC"
        edge = row["tick_lower"] if risky == 0 else row["tick_upper"]
        # Mint-ceil endpoint is conservative against burn-floor principal.
        raw = decision._amounts(
            int(row["liquidity"]),
            row["tick_lower"],
            row["tick_upper"],
            valuation.sqrt_at_tick(edge),
        )[risky]
        total += (
            F(raw)
            * F(D(value["assets"][symbol]["price_usd"]))
            / 10 ** valuation.DECIMALS[symbol]
        )
    return total


def allowlisted(value, pools):
    require(
        {r["pool_id"] for r in value["_prior_positions"]}
        <= {p["pool_id"] for p in pools},
        "existing pool no longer allowlisted",
    )


def eligible(pool, value):
    rows = value["_prior_positions"]
    pair = tuple(pool["key"][:2])
    return len(rows) < 2 and all(
        r["pool_id"] != pool["pool_id"]
        and pair != (int(r["currency0"], 16), int(r["currency1"], 16))
        for r in rows
    )


def liquidity_history(states):
    require(len(states) >= 2, "unknown liquidity history")
    amounts = [int(s["active_liquidity"]) for s in states]
    require(all(n > 0 for n in amounts), "unknown liquidity history")
    # >=20% below any earlier same-pool observation is a sharp decline.
    require(
        amounts[-1] * 5 > max(amounts[:-1]) * 4, "sharp same-pool liquidity decline"
    )
