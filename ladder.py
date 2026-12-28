"""Finite historical research. Never constructs or signs a transaction."""

from math import floor, isfinite, log

from replay import units


def bounds(q, tilt):
    step = 60 * log(1.0001)
    mid = floor(log(q * 1e-12) / step)
    high = mid + tilt
    return tuple(1e12 * 1.0001 ** (60 * t) for t in (high - 16, high))


def replay(rows, capital, mode, gas=0.03, slip=0.0005, scale=1):
    if (
        len(rows) != 57
        or mode not in ("staged", "dca", "pace")
        or not all(isfinite(x) and x >= 0 for x in (gas, capital, slip, scale))
        or not capital
        or scale > 1
    ):
        raise ValueError("input")
    cash = peak = capital
    fx = fy = cost = dd = ref = 0
    legs = []
    events = []
    curve = []
    for i, (ts, states) in enumerate(rows):
        q, x, y, _ = states[1]
        p = states[0][0]
        if not (isfinite(q) and isfinite(p) and p > 0 and abs(q / p - 1) < 0.02):
            raise ValueError("prices")
        if i:
            old, prev = rows[i - 1]
            r, u, v, _ = prev[1]
            if not 0 < ts - old < 36000 or x < u or y < v:
                raise ValueError("time/growth")
            for a, b, L in legs:
                if a <= r < b and a <= q < b:
                    m = 0.9 * scale * L * 1e12 / 2**128
                    fx += m * (x - u) / 1e18
                    fy += m * (y - v) / 1e6
        if i in (0, 14, 28, 42):
            tranche = 0.175 * capital
            prev_eth = fx + sum(L * units(q, a, b)[0] for a, b, L in legs)
            trend = p / rows[max(0, i - 4)][1][0][0] - 1
            lag = (ref - prev_eth) * p
            tilt = 8
            if mode == "pace":
                if trend < -0.03:
                    tilt = 0
                elif lag > 0.5 * tranche:
                    tilt = 14
            if mode == "dca":
                cost += gas + tranche * (0.0005 + slip)
                cash -= tranche
            else:
                a, b = bounds(q, tilt)
                ex, us = units(q, a, b)
                L = tranche / (ex * q + us)
                cost += gas + ex * L * q * (0.003 + slip)
                cash -= tranche
                legs.append((a, b, L))
            ref += tranche / p
            events.append(
                {
                    "ts": ts,
                    "trend": trend,
                    "lag_usd": lag if mode != "dca" else 0,
                    "tilt": tilt if mode != "dca" else None,
                    "price": p,
                    "amount": tranche,
                }
            )
        eth = (
            ref
            if mode == "dca"
            else fx + sum(L * units(q, a, b)[0] for a, b, L in legs)
        )
        stable = cash + fy + sum(L * units(q, a, b)[1] for a, b, L in legs)
        nav = eth * p + stable - cost - len(legs) * gas
        peak = max(peak, nav)
        dd = max(dd, 1 - nav / peak)
        curve.append(nav)
    return {
        "cash": cash,
        "eth": eth,
        "usdc": stable,
        "nav": curve[-1],
        "fee_eth": fx,
        "fee_usdc": fy,
        "cost": cost + len(legs) * gas,
        "dd": dd,
        "events": events,
        "curve": curve,
    }


def equivalent(r, reserve, p):
    """Hypothetical purchase, not inventory or operator authority."""
    excess = r["usdc"] - reserve
    if not (
        isfinite(excess) and excess >= -1e-8 and reserve >= 0 and isfinite(p) and p > 0
    ):
        raise ValueError("reserve")
    return r["eth"] + (max(0, excess * 0.999 - 0.03) - r["cost"]) / p
