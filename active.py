"""Offline LP replay with time-weighted observed coverage; no execution."""

from basket import DEC, PAIR, inventory, prices, start, stress, value


def accrue(prev, row, legs, earned):
    for k, a, b, L in legs:
        p, x, y = row[k]
        r, u, v = prev[k]
        if x < u or y < v:
            raise ValueError("counter")
        if a <= p < b and a <= r < b:
            i, j, _ = PAIR[k]
            scale = 0.9 * L * 10 ** ((DEC[i] + DEC[j]) / 2) / 2**128
            earned[i] += scale * (x - u) / 10 ** DEC[i]
            earned[j] += scale * (y - v) / 10 ** DEC[j]


def simulate(rows, times, mode, gas=0.0001, stop=None):
    if (
        len(rows) != len(times)
        or len(rows) < 2
        or mode not in ("static", "active", "hold")
        or not 0 <= gas < 1
    ):
        raise ValueError("inputs")
    if stop is not None and (type(stop) != int or stop < 0):
        raise ValueError("stop")
    idle, legs = start(
        rows[0],
        "hold" if mode == "hold" or stop == 0 or gas * 3 > 0.003 else "static",
        set(),
    )
    log = []
    last = [times[0]] * 3
    outside = [0] * 3
    turn = 0.0
    nav = 1.0
    px = prices(rows[0])
    inv = idle
    earned = [0.0, 0.0, 0.0]
    cost = gas * len(legs)
    working = coverage = 0.0
    peak = 1.0
    dd = 0.0
    for n, s in enumerate(rows):
        px = prices(s)
        quotes = [z[0] for z in s]
        if n:
            accrue(rows[n - 1], s, legs, earned)
        inv = inventory(idle, legs, quotes)
        total = value(inv, px) + value(earned, px)
        nav = total - cost
        peak = max(peak, nav)
        dd = max(dd, 1 - nav / peak)
        if n == len(rows) - 1:
            break
        dt = times[n + 1] - times[n]
        if not 0 < dt < 36000:
            raise ValueError("time")
        if mode == "active" and (stop is None or n < stop) and len(log) < 6:
            for k, leg in enumerate(legs):
                outside[k] = 0 if leg[1] <= quotes[k] < leg[2] else outside[k] + 1
                if outside[k] < 2 or times[n] - last[k] < 86400:
                    continue
                old = inventory([0.0, 0.0, 0.0], [leg], quotes)
                amount = value(old, px)
                _, fresh = start(s, "static", set(), share=0.1)
                _, a, b, L = fresh[k]
                replacement = (k, a, b, L * amount / 0.1)
                new = inventory([0.0, 0.0, 0.0], [replacement], quotes)
                volume = (
                    sum(abs(x - y) * p for x, y, p in zip(old, new, px, strict=True))
                    / 2
                )
                charge = gas + volume * ((0.003 if k == 0 else 0.0005) + 0.0005)
                candidate = legs.copy()
                candidate[k] = replacement
                if (
                    cost + charge > 0.003
                    or turn + volume > 0.35
                    or stress(
                        [x + y for x, y in zip(idle, earned, strict=True)],
                        candidate,
                        px,
                    )
                    > 0.51
                ):
                    continue
                legs = candidate
                last[k] = times[n]
                outside[k] = 0
                turn += volume
                cost += charge
                log.append((n, k, charge, volume))
                dd = max(dd, 1 - (total - cost) / peak)
                break
        live = [leg for leg in legs if leg[1] <= quotes[leg[0]] < leg[2]]
        working += dt * value(inventory([0.0, 0.0, 0.0], live, quotes), px) / total
        coverage += dt * bool(live)
    duration = times[-1] - times[0]
    return {
        "ret": nav - 1,
        "fees": value(earned, px),
        "dd": dd,
        "cost": cost,
        "working": working / duration,
        "coverage": coverage / duration,
        "moves": len(log),
        "log": log,
        "turn": turn,
        "principal": inv,
        "earned": earned,
    }
