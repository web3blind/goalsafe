import json
import time
from pathlib import Path

import requests

from market import batch, call, decode


def at(ts):
    return max(52368126 + (ts - 1791525599) // 2, 64464126 + 5 * (ts - 1796083200))


blocks = [at(1796083200 + (i - 224) * 21600) for i in range(225)]


def check(r, i):
    if r["block"] != blocks[i] or abs(r["ts"] - (1796083200 + (i - 224) * 21600)) > 1:
        raise ValueError("bad time")
    for x, f in zip(r["raw"], [500, 3000], strict=True):
        decode(x, f)


def collect():
    p = Path("data/earlier.jsonl")
    old = p.read_text().splitlines() if p.exists() else []
    for i, line in enumerate(old):
        check(json.loads(line), i)
    if int(batch("base", [("eth_chainId", [])])[0], 16) != 8453:
        raise ValueError("chain")
    for i in range(len(old), len(blocks), 3):
        ops = [
            op
            for b in blocks[i : i + 3]
            for op in [
                ("eth_getBlockByNumber", [hex(b), False]),
                call("base", 500, b),
                call("base", 3000, b),
            ]
        ]
        for attempt in range(4):
            time.sleep([0.65, 3, 7, 15][attempt])
            try:
                rows = batch("base", ops)
                break
            except (requests.RequestException, ValueError):
                if attempt == 3:
                    raise
        for j, (z, x, y) in enumerate(
            zip(rows[::3], rows[1::3], rows[2::3], strict=True)
        ):
            r = {
                "block": int(z["number"], 16),
                "ts": int(z["timestamp"], 16),
                "hash": z["hash"],
                "raw": [x, y],
            }
            check(r, i + j)
            with p.open("a") as out:
                print(json.dumps(r), file=out)


if __name__ == "__main__":
    collect()
