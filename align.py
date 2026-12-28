from market import Path, batch, call, decode, json, time


def align():
    anchor = json.loads(Path("data/base.jsonl").read_text().splitlines()[-1])
    out = Path("data/aligned.jsonl")
    timeline = [
        json.loads(line)["ts"]
        for line in Path("data/arbitrum.jsonl").read_text().splitlines()
    ]
    for j in range(
        len(out.read_text().splitlines()) if out.exists() else 0, len(timeline), 3
    ):
        blocks = [
            anchor["block"] + 5 * (ts - anchor["ts"]) for ts in timeline[j : j + 3]
        ]
        ops = [
            op
            for b in blocks
            for op in [
                ("eth_getBlockByNumber", [hex(b), False]),
                call("base", 500, b),
                call("base", 3000, b),
            ]
        ]
        time.sleep(1)
        rows = batch("base", ops)
        for i, (b, z, x, y) in enumerate(
            zip(blocks, rows[::3], rows[1::3], rows[2::3])
        ):
            if int(z["number"], 16) != b or int(z["timestamp"], 16) != timeline[j + i]:
                raise ValueError("alignment")
            decode(x, 500)
            decode(y, 3000)
            with out.open("a") as f:
                print(
                    json.dumps(
                        {
                            "block": b,
                            "ts": timeline[j + i],
                            "hash": z["hash"],
                            "raw": [x, y],
                        }
                    ),
                    file=f,
                )


if __name__ == "__main__":
    align()
