"""Public pool-only acceptance receipt; no account or private state discovery."""

import itertools
import json
from decimal import Context, localcontext
from decimal import Decimal as D
from pathlib import Path
from types import SimpleNamespace

import controller
import decision
import depth
import entry
import forecast_ranges as fr
import inventory
import oracle_check as oc
import service_provider as sp
import valuation


def main():
    p = sp.ServiceProvider("0x" + "1" * 40, "0x" + "2" * 40)
    results = (
        json.loads(Path("A-public.json").read_text())
        if Path("A-public.json").exists()
        else []
    )
    try:
        rpc = p._rpc
        assert int(rpc("eth_chainId", []), 16) == 8453
        read = controller._planner(rpc)
        head = rpc("eth_getBlockByNumber", ["safe", False])
        valuation._head_valid(head)
        heads = read._history(head)
        for symbols in [("ETH", "USDC"), ("USDC", "cbBTC")]:
            for fee, spacing in [(3000, 60)]:
                key = [int(valuation.TOKENS[s], 16) for s in symbols] + [
                    fee,
                    spacing,
                    0,
                ]
                pool = {
                    "pool_id": "0x" + oc.digest(depth.abi(*key)),
                    "pair": "/".join(symbols),
                    "tick_spacing": spacing,
                    "fee": fee,
                }
                row = {"pair": pool["pair"], "fee": fee, "pool_id": pool["pool_id"]}
                try:
                    states = [read._state(pool, h) for h in heads]
                    tick = states[-1]["tick"]
                    # Intentionally new aligned boundaries, locate nearest uninitialized
                    # edges OUTSIDE a conservative +/-600 tick target, at the safe pin.
                    band = [
                        tick // spacing * spacing - 600,
                        tick // spacing * spacing + 600,
                    ]
                    bitmap = {}
                    for i, step in [(0, -spacing), (1, spacing)]:
                        for _ in range(4096):
                            compressed = band[i] // spacing
                            word, bit = compressed >> 8, compressed % 256
                            if word not in bitmap:
                                ws = int(
                                    oc.digest(
                                        depth.abi(word % 2**256, fr.slot(pool) + 5)
                                    ),
                                    16,
                                )
                                bitmap[word] = fr.load(rpc, head, ws, 1)[0]
                            if not bitmap[word] & (1 << bit):
                                ts = int(
                                    oc.digest(
                                        depth.abi(band[i] % 2**256, fr.slot(pool) + 4)
                                    ),
                                    16,
                                )
                                assert fr.load(rpc, head, ts, 3)[0] % 2**128 == 0
                                break
                            band[i] += step
                        else:
                            raise ValueError("no bounded new edge")
                    inner, proof = fr.select(rpc, pool, heads, tuple(band))
                    growth = [
                        fr.inside(rpc, pool, h, inner, s["tick"])
                        for h, s in zip(heads, states)
                    ]
                    deltas = [
                        [b - a for a, b in zip(x, y)]
                        for x, y in itertools.pairwise(growth)
                    ]
                    assert all(n >= 0 for pair in deltas for n in pair)
                    row.update(
                        target=band,
                        evidence_range=inner,
                        continuity=proof,
                        samples=[
                            {
                                "block": int(h["number"], 16),
                                "hash": h["hash"],
                                "tick": s["tick"],
                                "growth_x128": g,
                            }
                            for h, s, g in zip(heads, states, growth)
                        ],
                        interval_growth_x128=deltas,
                        positive_history=all(
                            any(n > 0 for n in pair) for pair in deltas
                        ),
                    )
                    # Functional forecast uses only pool marks and the immutable
                    # implementation's public charge constant, not an account.
                    charge = read._view(
                        inventory.IMPLEMENTATION, "PROTOCOL_FEE_BPS()", entry._pin(head)
                    )[0]

                    def view(target, sig, pin):
                        assert sig == "PROTOCOL_FEE_BPS()"
                        return read._view(inventory.IMPLEMENTATION, sig, pin)

                    q = D(states[-1]["sqrt_price_x96"]) ** 2 / D(2**192)
                    ratio = q * D(10) ** (
                        decision.DECIMALS[symbols[0]] - decision.DECIMALS[symbols[1]]
                    )
                    prices = (
                        [ratio, D(1)] if symbols[1] == "USDC" else [D(1), 1 / ratio]
                    )
                    value = {
                        "assets": {
                            s: {"price_usd": str(v)} for s, v in zip(symbols, prices)
                        }
                    }
                    rate, evidence = p._forecast(
                        SimpleNamespace(_view=view),
                        pool,
                        heads,
                        states,
                        tuple(band),
                        {"liquidity": "1000000000000"},
                        value,
                    )
                    row.update(
                        empirical_rate=str(rate),
                        forecast=evidence,
                        marks="current pool implied; NOT independent oracle approval",
                        charge_bps=charge,
                    )
                    # Negative same pool history, fully charged; never fake a positive.
                    zero, denied = p._forecast(
                        SimpleNamespace(_view=lambda *a: [10000]),
                        pool,
                        heads,
                        states,
                        tuple(band),
                        {"liquidity": "1000000000000"},
                        value,
                    )
                    assert zero == 0
                    row["full_charge_negative"] = denied["reason_codes"]
                except (
                    ValueError,
                    KeyError,
                    TypeError,
                    ArithmeticError,
                    AssertionError,
                ) as exc:
                    row.update(error=type(exc).__name__ + ": " + str(exc))
                results.append(row)
                Path("A-public.json").write_text(
                    json.dumps(results, indent=2, default=str) + "\n"
                )
                print(
                    json.dumps(
                        {
                            k: v
                            for k, v in row.items()
                            if k not in ("samples", "forecast", "continuity")
                        },
                        default=str,
                    ),
                    flush=True,
                )
    finally:
        p.close()


if __name__ == "__main__":
    with localcontext(Context(prec=200)):
        main()
