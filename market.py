import json
import time
from pathlib import Path

import requests
from Crypto.Hash import keccak

NET = {
    "arbitrum": (
        42161,
        "https://arbitrum.gateway.tenderly.co",
        "0x360e68faccca8ca495c1b759fd9eee466db9fb32",
        "af88d065e77c8cc2239327c5edb3a432268e5831",
        14400,
    ),
    "base": (
        8453,
        "https://mainnet.base.org",
        "0x498581ff718922c3f8e6a244956af099b2652b2b",
        "833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        1800,
    ),
}


def h(b):
    return keccak.new(digest_bits=256, data=b).hexdigest()


def abi(*nums):
    return b"".join(x.to_bytes(32, "big") for x in nums)


def pid(n, f):
    return "0x" + h(abi(0, int(NET[n][3], 16), f, {500: 10, 3000: 60}[f], 0))


def call(n, f, b):
    slot = int(h(abi(int(pid(n, f), 16), 6)), 16)
    return (
        "eth_call",
        [
            {
                "to": NET[n][2],
                "data": "0x" + h(b"extsload(bytes32,uint256)")[:8] + abi(slot, 4).hex(),
            },
            hex(b),
        ],
    )


def batch(n, ops):
    if any(
        m
        not in (
            "eth_chainId",
            "eth_blockNumber",
            "eth_getBlockByNumber",
            "eth_call",
            "eth_gasPrice",
        )
        for m, p in ops
    ):
        raise ValueError("read only")
    r = requests.post(
        NET[n][1],
        json=[
            {"jsonrpc": "2.0", "id": i, "method": m, "params": p}
            for i, (m, p) in enumerate(ops, 1)
        ],
        timeout=15,
        allow_redirects=False,
    )
    r.raise_for_status()
    a = sorted(r.json(), key=lambda x: x["id"])
    if [x["id"] for x in a] != list(range(1, len(ops) + 1)) or any(
        "result" not in x for x in a
    ):
        raise ValueError(str([i.get("error") for i in a])[:200])
    return [x["result"] for x in a]


def decode(s, f):
    if len(s) != 386:
        raise ValueError("bad length")
    a, b, w, x, y, L = [int(s[i : i + 64], 16) for i in range(2, len(s), 64)]
    p = ((w % (2**160)) / 2**96) ** 2 * 1e12
    if (a, b, w >> 208) != (32, 4, f) or not p or not L:
        raise ValueError("pool mismatch")
    return p, x, y, L


def collect(n):
    chain, head, gas = batch(
        n, [("eth_chainId", []), ("eth_blockNumber", []), ("eth_gasPrice", [])]
    )
    if int(chain, 16) != NET[n][0]:
        raise ValueError("chain")
    path = Path(f"data/{n}.jsonl")
    start = int(head, 16) - 100
    if path.exists():
        start = json.loads(path.read_text().splitlines()[0])["block"] + NET[n][-1] * 336
    size = 1 if n == "arbitrum" else 3
    for j in range(
        len(path.read_text().splitlines()) if path.exists() else 0, 57, size
    ):
        blocks = [
            start - NET[n][-1] * 6 * (56 - i) for i in range(j, min(j + size, 57))
        ]
        ops = [
            op
            for b in blocks
            for op in [
                ("eth_getBlockByNumber", [hex(b), False]),
                call(n, 500, b),
                call(n, 3000, b),
            ]
        ]
        time.sleep(2)
        rows = batch(n, ops)
        for b, z, x, y in zip(blocks, rows[::3], rows[1::3], rows[2::3]):
            if int(z["number"], 16) != b:
                raise ValueError("block")
            print(n, b, round(decode(x, 500)[0]), round(decode(y, 3000)[0]), flush=True)
            with path.open("a") as out:
                print(
                    json.dumps(
                        {
                            "block": b,
                            "ts": int(z["timestamp"], 16),
                            "hash": z["hash"],
                            "gas": int(gas, 16),
                            "raw": [x, y],
                        }
                    ),
                    file=out,
                )


if __name__ == "__main__":
    import sys

    collect(sys.argv[1])
