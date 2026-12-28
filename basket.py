"""Relative returns; no signer or transaction generation."""

from math import floor, isfinite, log

from basket_data import Path, decode, json, source
from replay import units

PAIR = ((0, 2, 60), (0, 1, 10), (2, 1, 10))
DEC = (18, 8, 6)
TARGET = (0.4, 0.4, 0.2)


def history():
    out = []
    for a, t in zip(
        source(),
        map(json.loads, Path("data/triangle.jsonl").read_text().splitlines()),
        strict=True,
    ):
        if a["hash"] != t["hash"]:
            raise ValueError("fork")
        row = []
        for (i, j, _), raw, f in zip(
            PAIR, [a["raw"][1], *t["raw"]], [3000, 500, 500], strict=True
        ):
            p, x, y, _ = decode(raw, f)
            row.append((p * 10 ** (DEC[i] - DEC[j] - 12), x, y))
        out.append(row)
    return out


def prices(row):
    p, q, r = [s[0] for s in row]
    if not all(isfinite(x) and x > 0 for x in (p, q, r)) or abs(p * r / q - 1) > 0.02:
        raise ValueError("cross price")
    return (p, 1 / r, 1.0)


def value(inv, px):
    return sum(x * y for x, y in zip(inv, px, strict=True))


def weights(inv, px):
    total = value(inv, px)
    return [x * y / total for x, y in zip(inv, px, strict=True)]


def inventory(idle, legs, quotes):
    bag = idle.copy()
    for k, a, b, L in legs:
        i, j, _ = PAIR[k]
        x, y = units(quotes[k], a, b)
        bag[i] += x * L
        bag[j] += y * L
    return bag


def start(s, mode, blocked, share=0.1):
    if not 0 < share <= 1:
        raise ValueError("share")
    px = prices(s)
    idle = [w / p for w, p in zip(TARGET, px, strict=True)]
    legs = []
    if mode in ("hold", "calendar"):
        return idle, legs
    for k, (i, j, step) in enumerate(PAIR):
        if {i, j} & blocked:
            continue
        q = s[k][0]
        factor = 10 ** (DEC[i] - DEC[j])
        mid = floor(log(q / factor) / log(1.0001) / step) * step
        a, b = [factor * 1.0001 ** (mid + d) for d in (-1200, 1200)]
        x, y = units(q, a, b)
        L = share / (x * px[i] + y * px[j])
        idle[i] -= x * L
        idle[j] -= y * L
        legs.append((k, a, b, L))
    if min(idle) < 0:
        raise ValueError("insufficient idle")
    return idle, legs


def stress(idle, legs, px):
    worst = 0
    for e, b, u in [
        (1, 1, 1),
        (0.8, 1, 1),
        (1, 1.3, 1),
        (0.8, 0.8, 1),
        (1, 1, 0.9),
        (1, 0.7, 1),
        (1.3, 1, 1),
    ]:
        p = (px[0] * e, px[1] * b, u)
        bag = inventory(idle, legs, [p[i] / p[j] for i, j, _ in PAIR])
        worst = max(worst, max(weights(bag, p)[:2]))
    return worst


def trial(rows, mode, blocked=frozenset(), fees=True, share=0.1):
    if mode not in ("hold", "calendar", "static", "guard") or len(rows) != 57:
        raise ValueError("invalid trial")
    idle, legs = start(rows[0], mode, blocked, share)
    px = prices(rows[0])
    pre = stress(idle, legs, px)
    if mode == "guard" and pre > 0.51:
        # Only reduce deployment, never trade the core.
        idle, legs = start(rows[0], mode, {2} | set(blocked), share)
        if stress(idle, legs, px) > 0.51:
            idle, legs = start(rows[0], "hold", blocked)
    worst = stress(idle, legs, px)
    peak = 1
    dd = drift = cost = 0
    earned = [0.0, 0.0, 0.0]
    for n, s in enumerate(rows):
        px = prices(s)
        if n and fees:
            for k, a, b, L in legs:
                i, j, _ = PAIR[k]
                p, x, y = s[k]
                r, u, v = rows[n - 1][k]
                if x < u or y < v:
                    raise ValueError("fee counter")
                if a <= p < b and a <= r < b:
                    m = 0.9 * L * 10 ** ((DEC[i] + DEC[j]) / 2) / 2**128
                    earned[i] += m * (x - u) / 10 ** DEC[i]
                    earned[j] += m * (y - v) / 10 ** DEC[j]
        if mode == "calendar" and n == 28:
            total = value(idle, px)
            target = [total * w / p for w, p in zip(TARGET, px, strict=True)]
            cost = (
                0.001
                * sum(abs(x - y) * p for x, y, p in zip(idle, target, px, strict=True))
                / 2
            )
            idle = target
        inv = inventory(idle, legs, [x[0] for x in s])
        inv = [x + y for x, y in zip(inv, earned, strict=True)]
        nav = value(inv, px) - cost
        peak = max(peak, nav)
        dd = max(dd, 1 - nav / peak)
        drift = max(
            drift,
            max(abs(x - y) for x, y in zip(weights(inv, px), TARGET, strict=True)),
        )
    return {
        "ret": nav - 1,
        "dd": dd,
        "drift": drift,
        "count": len(legs),
        "stress": worst,
        "pre": pre,
        "fee": value(earned, px),
        "inventory": inv,
    }
