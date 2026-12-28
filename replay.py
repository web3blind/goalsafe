from math import sqrt

from market import Path, decode, json


def units(p, a, b):
    s = sqrt(min(b, max(a, p)))
    return 1 / s - 1 / sqrt(b), s - sqrt(a)


def guard(reply, eligible):
    return "MOVE" if eligible is True and reply == {"action": "MOVE"} else "HOLD"


def load(n):
    out = []
    for r in map(json.loads, Path(f"data/{n}.jsonl").read_text().splitlines()):
        out.append(
            (
                r["ts"],
                [decode(s, f) for s, f in zip(r["raw"], [500, 3000], strict=True)],
            )
        )
    return out


def simulate(
    rows, capital, choice, gas=0.03, friction=1, scale=1, advisor=None, ai_cost=0.01
):
    if len(rows) < 2 or capital <= 0 or gas < 0 or friction < 0 or not 0 <= scale <= 1:
        raise ValueError("input")
    fees = [0.0005, 0.003]
    if choice not in [
        "hold",
        "buy",
        "dca",
        "dca70",
        "500",
        "3000",
        "split",
        "adaptive",
        "edge",
        "agent",
    ]:
        raise ValueError("choice")
    cash = peak = capital
    eth = fx = fy = cost = dd = 0
    legs = []
    log = []
    curve = []
    above = None
    for i, (ts, states) in enumerate(rows):
        p = sum(s[0] for s in states) / 2
        if abs(states[0][0] / states[1][0] - 1) > 0.02:
            raise ValueError("price disagreement")
        if i:
            old, prev = rows[i - 1]
            if not 0 < ts - old < 36000:
                raise ValueError("time gap")
            for k, a, b, L in legs:
                q, x, y, _ = states[k]
                r, u, v, _ = prev[k]
                if x < u or y < v:
                    raise ValueError("growth reset")
                if a <= q < b and a <= r < b:
                    mult = 0.9 * scale * L * 1e12 / 2**128
                    fx += mult * (x - u) / 1e18
                    fy += mult * (y - v) / 1e6
        if choice in ("buy", "dca", "dca70"):
            parts = 1 if choice == "buy" else 4
            if i in [j * (len(rows) - 1) // parts for j in range(parts)]:
                amount = capital / parts * (0.7 if choice == "dca70" else 1)
                cash -= amount
                eth += amount / p
                cost += gas + amount * 0.001 * friction
        elif not i and choice != "hold":
            k = int(choice in ["3000", "split", "adaptive", "agent"])
            ladder = (
                [(k, 1, 0.905, 1)]
                if choice == "edge"
                else [
                    (k, 0.4, 0.92, 1.08),
                    (k if choice in ["500", "3000"] else 0, 0.3, 0.85, 0.98),
                ]
            )
            for k, w, lo, hi in ladder:
                q = states[k][0]
                a = q * lo
                b = q * hi
                x, y = units(q, a, b)
                L = w * capital / (x * p + y)
                cash -= w * capital
                legs.append((k, a, b, L))
                cost += gas + L * x * p * (fees[k] + 0.0005) * friction
        if legs and i and i < len(rows) - 1:
            k, a, b, L = legs[0]
            q = states[k][0]
            above = (ts if above is None else above) if q > b else None
            if (
                above is not None
                and ts - above >= 43200
                and choice in ["adaptive", "agent", "edge"]
            ):
                allowed = choice == "edge" or (
                    cost + gas + ai_cost < capital * 0.005
                    and p / rows[i - 2][1][0][0] < 1.05
                )
                decision = "MOVE" if allowed else "HOLD"
                event = {
                    "ts": ts,
                    "price": p,
                    "hours": (ts - above) / 3600,
                    "cost": cost,
                    "gas": gas,
                    "allowed": allowed,
                }
                if choice == "agent":
                    reply = advisor(dict(event)) if allowed and advisor else None
                    if allowed and advisor:
                        cost += ai_cost
                    decision = guard(reply, allowed)
                log.append(dict(event, decision=decision))
                if decision == "MOVE":
                    val = L * units(q, a, b)[1]
                    a = q * (0.905 if choice == "edge" else 0.92)
                    b = q
                    legs[0] = (k, a, b, val / units(q, a, b)[1])
                    cost += gas
                    above = None
        X, Y = eth + fx, cash + fy
        for k, a, b, L in legs:
            x, y = units(states[k][0], a, b)
            X += x * L
            Y += y * L
        nav = X * p + Y - cost - (len(legs) * gas if i == len(rows) - 1 else 0)
        peak = max(peak, nav)
        dd = max(dd, 1 - nav / peak)
        curve.append(nav)
    return {
        "nav": nav,
        "eth": X,
        "usdc": Y,
        "fee_eth": fx,
        "fee_usdc": fy,
        "cost": cost + len(legs) * gas,
        "dd": dd,
        "log": log,
        "curve": curve,
    }
