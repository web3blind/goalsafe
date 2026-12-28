"""Base type-2 fee selection. Only L2 is capped by the signature."""

from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal

import limits


@dataclass(frozen=True)
class Cap:
    gas: int
    max_fee: int
    priority: int
    wei: int
    price_e8: int


def cap(q, latest_base):
    if q["chain_id"] != 8453 or type(latest_base) is not int or latest_base <= 0:
        raise ValueError("chain or base")
    gas = q["buffered_gas"]
    base = max(latest_base, int(q["base_fee_per_gas_wei"]))
    tip = int(q["priority_fee_per_gas_wei"])
    l1 = int(q["l1_fee_upper_bound_wei"])
    op = int(q["budget_operator_fee_wei"])
    price = Decimal(q["eth_usd"])
    if (
        type(gas) is not int
        or gas < 21000
        or tip < 0
        or l1 <= 0
        or op < 0
        or not price.is_finite()
        or price <= 0
    ):
        raise ValueError("invalid quote")
    # Keep 2% FX headroom and twice the data and operator estimates.
    price_e8 = int((price * 102000000).to_integral_value(rounding=ROUND_CEILING))
    extra = 2 * (l1 + op)
    budget = min(
        limits.CENT // price_e8,
        int(q["operator_balance_wei"]),
        int(q["remaining_budget_wei"]),
    )
    maximum = min(2 * base + tip, (budget - extra) // gas)
    if maximum < base + tip:
        raise ValueError("insufficient fee budget")
    return Cap(gas, maximum, tip, gas * maximum + extra, price_e8)


def once(db, now, nonce, principal, fees, verified_raw, post):
    """Caller has decoded, checked sender and exact signed fields. Never replay."""
    from oracle_check import digest

    if (
        type(verified_raw) is not bytes
        or not verified_raw.startswith(b"\x02")
        or fees.wei < fees.gas * fees.max_fee
    ):
        raise ValueError("invalid envelope")
    txid = digest(verified_raw)
    limits.reserve(
        db,
        now,
        digest=txid,
        nonce=nonce,
        wei=fees.wei,
        price_e8=fees.price_e8,
        principal=principal,
    )
    try:
        result = post(verified_raw)
    except (OSError, RuntimeError, ValueError, TypeError):
        result = None
    if result != "0x" + txid:
        raise RuntimeError("unconfirmed: " + txid)
    return result
