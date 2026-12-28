"""Read-only RECENTER quote on a pinned, allowlisted snapshot. Never a permit."""

import entry
import shadow
import valuation

USDC = int(valuation.TOKENS["USDC"], 16)
PAIRS = ((0, USDC), (USDC, int(valuation.TOKENS["cbBTC"], 16)))


def quote(read, pool, state, head, lo, hi, amount):
    a, b, fee, spacing, hooks = pool["key"]
    if (a, b) not in PAIRS or hooks or not 0 <= fee < 1000000 or spacing <= 0:
        raise ValueError("unsupported pool")
    if type(amount) is not int or not 0 < amount <= 25000000:
        raise ValueError("invalid USDC input")
    tick = state["tick"]
    sides = (tick - lo, hi - tick)
    if (lo % spacing or hi % spacing or min(sides) < entry.POLICY.min_half_width_ticks
            or max(sides) > entry.POLICY.max_half_width_ticks):
        raise ValueError("invalid service range")
    pin = entry._pin(head)
    direction = a == USDC
    x = int(state["sqrt_price_x96"])
    limit = (x * 999501 + 999999) // 1000000 if direction else x * 1000499 // 1000000
    if not 0 < limit < 2**160 or limit == x:
        raise ValueError("invalid price limit")
    out = read._quote(pool, state, direction, amount, pin)
    if type(out) is not int or not 0 < out < 2**128 // 10:
        raise ValueError("invalid output")
    for side, size in ((direction, amount), (not direction, out)):
        read._quote(pool, state, side, size * 10, pin, depth_probe=True)
    checked = read._view(shadow.ORACLE, shadow.CHECK, pin, *pool["key"],
                         int(direction), amount, limit, lo, hi)[0]
    if type(checked) is not int or checked != 1:
        raise ValueError("oracle rejected range or swap")
    return {"zero_for_one": direction, "swap_amount_in": amount, "swap_price_limit": limit,
            "min_amount_out": (out * 999 + 999) // 1000, "quoted_amount_out": out}
