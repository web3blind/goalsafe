import json
import time
from pathlib import Path

from market import NET, abi, batch, decode, h

BTC = int("cbb7c0000ab88b473b1f5afd9ef808440eed33bf", 16)
ids = ["0x" + h(abi(i, BTC, 500, 10, 0)) for i in (0, int(NET["base"][3], 16))]


def read(k, b):
    slot = int(h(abi(int(k, 16), 6)), 16)
    return (
        "eth_call",
        [
            {
                "to": NET["base"][2],
                "data": "0x" + h(b"extsload(bytes32,uint256)")[:8] + abi(slot, 4).hex(),
            },
            hex(b),
        ],
    )


def source():
    return [
        json.loads(x)
        for name in ("earlier", "aligned")
        for x in Path("data/" + name + ".jsonl").read_text().splitlines()
    ]


def collect():
    if int(batch("base", [("eth_chainId", [])])[0], 16) != 8453:
        raise ValueError("chain")
    archive = source()
    p = Path("data/triangle.jsonl")
    n = len(p.read_text().splitlines()) if p.exists() else 0
    for j in range(n, len(archive), 3):
        group = archive[j : j + 3]
        ops = []
        for a in group:
            b = a["block"]
            ops.append(("eth_getBlockByNumber", [hex(b), False]))
            ops.extend(read(k, b) for k in ids)
        time.sleep(0.65)
        res = batch("base", ops)
        for a, z, x, y in zip(group, res[::3], res[1::3], res[2::3], strict=True):
            if z["hash"] != a["hash"] or int(z["timestamp"], 16) != a["ts"]:
                raise ValueError("block")
            decode(x, 500)
            decode(y, 500)
            with p.open("a") as out:
                print(json.dumps({"hash": z["hash"], "raw": [x, y]}), file=out)


if __name__ == "__main__":
    collect()
