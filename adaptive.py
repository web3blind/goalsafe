"""Paper only. Events keyed to first observed sample, not occurrence."""

from basket import DEC, TARGET, inventory, prices, start, stress, value, weights


def card(rows):
    return [round(100 * (rows[12][1][0] / rows[n][1][0] - 1), 3) for n in (0, 4, 8)]


def evaluate(rows, mode, vote=None, events=(), ai_cost=0.00001, gas=0.0001, fees=True):
    if (
        len(rows) != 57
        or mode not in ("hold", "dynamic", "rules", "ai")
        or not (0 <= ai_cost < 1 and 0 <= gas < 1)
    ):
        raise ValueError("input")
    idle, legs = start(rows[0], "hold", set())
    peak = 1.0
    dd = drift = cost = turn = 0.0
    earned = [0.0, 0.0, 0.0]
    alerts = []
    target = TARGET
    reason = "baseline"
    for n, s in enumerate(rows):
        px = prices(s)
        t, blocked = policy(rows[: n + 1], events)
        if blocked and not alerts:
            alerts.append(n)
        if n == 12 and mode != "hold" and t is not None:
            target = t
            nav = value(idle, px)
            desired = [nav * w / p for w, p in zip(t, px, strict=True)]
            turn = (
                sum(abs(x - y) * p for x, y, p in zip(idle, desired, px, strict=True))
                / 2
            )
            cost = turn * 0.001
            idle = desired
            if mode in ("rules", "ai"):
                _, candidate = start(s, "static", blocked | {2}, share=0.1 * nav)
                used = inventory([0.0, 0.0, 0.0], candidate, [q[0] for q in s])
                left = [x - y for x, y in zip(idle, used, strict=True)]
                reason = "risk"
                if candidate and min(left) >= 0 and stress(left, candidate, px) <= 0.51:
                    if mode == "ai":
                        cost += ai_cost
                    if mode == "rules" or vote == {"action": "OPEN"}:
                        legs = candidate
                        idle = left
                        cost += gas
                        reason = "open"
                    else:
                        reason = (
                            "veto" if vote == {"action": "HOLD"} else "no valid vote"
                        )
        if n > 12 and legs and fees:
            k, a, b, L = legs[0]
            p, x, y = s[k]
            r, u, v = rows[n - 1][k]
            if x < u or y < v:
                raise ValueError("fee counter")
            if a <= p < b and a <= r < b:
                m = 0.9 * L * 10 ** ((DEC[0] + DEC[1]) / 2) / 2**128
                earned[0] += m * (x - u) / 10 ** DEC[0]
                earned[1] += m * (y - v) / 10 ** DEC[1]
        inv = [
            x + y
            for x, y in zip(
                inventory(idle, legs, [q[0] for q in s]), earned, strict=True
            )
        ]
        nav = value(inv, px) - cost
        peak = max(peak, nav)
        dd = max(dd, 1 - nav / peak)
        drift = max(
            drift,
            max(abs(x - y) for x, y in zip(weights(inv, px), target, strict=True)),
        )
    return {
        "ret": nav - 1,
        "dd": dd,
        "drift": drift,
        "lp": len(legs),
        "reason": reason,
        "cost": cost,
        "turnover": turn,
        "fees": value(earned, px),
        "earned": earned,
        "idle": idle,
        "inventory": inv,
        "target": target,
        "alerts": alerts,
    }


def policy(rows, events):
    blocked = set()
    for n, i, status in events:
        if (
            type(n) != int
            or n < 0
            or type(i) != int
            or i not in range(3)
            or status != "stop"
        ):
            raise ValueError("event")
        if n < len(rows):
            blocked.add(i)
    if 2 in blocked:
        return None, {0, 1, 2}
    now = prices(rows[-1])
    prior = prices(rows[max(0, len(rows) - 5)])
    w = [
        0 if i in blocked else 0.30 if abs(now[i] / prior[i] - 1) > 0.04 else 0.40
        for i in range(2)
    ]
    return (*w, 1 - sum(w)), blocked
