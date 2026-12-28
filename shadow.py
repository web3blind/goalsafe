"""One-shot Base simulation. No wallet access or broadcast transport."""

import json
from decimal import Decimal as D
from pathlib import Path

import depth as d
import inventory
import maintenance
import manager_read as m
import oracle_check as o

ORACLE = "0x0A55A8e0Ee3d58e8D7d82803d70092903c593a96"
CHECK = (
    "checkOp((address,address,uint24,int24,address),bool,uint256,uint256,int24,int24)"
)
ALLOC = "allocate((bytes32,bytes32,int24,int24,bool,uint256,uint160,uint256,uint256,uint256,uint128)[])"
Q = 2**96


def ranges(tick, step, reference):
    bottom = (tick - 1) // step * step
    top = (tick // step + 1) * step
    mid = round(2 * reference / step)
    left = mid // 2 - 1200 // step
    return [
        (bottom - 1200, bottom),
        (top, top + 1200),
        (left * step, (mid - left) * step),
    ]


INPUT = 2500000


def guard(count, balance):
    if count != 0 or balance < 4 * INPUT:
        raise ValueError("initial inventory required")


def leg(pid, band, z, out, sqrt):
    lo, hi = band
    a, b = [D("1.0001") ** (D(t) / 2) for t in band]
    x = D(sqrt) / Q
    if not a < x < b:
        raise ValueError("not in range")
    floor = out * 999 // 1000
    v, w = (INPUT, floor) if z else (floor, INPUT)
    liq = int(min(v * x * b / (b - x), w / (x - a)) * D(".99"))
    if not 0 < liq < 2**128 or floor <= 0:
        raise ValueError("bad quote")
    limit = sqrt * (999 if z else 1001) // 1000
    salt = int(o.digest(b"paper" + d.abi(pid)), 16)
    return (pid, salt, lo, hi, int(z), INPUT, limit, floor, v, w, liq)


def encode(sig, *args):
    return "0x" + o.digest(sig.encode())[:8] + d.abi(*(x % 2**256 for x in args)).hex()


def minimum(tick, step):
    edge = tick // step * step
    return [(edge - step, edge), (edge + step, edge + 2 * step)]


def bid(pid, band, tick):
    lo, hi = band
    if not tick < lo < hi:
        raise ValueError("not token0 only")
    a, b = [D("1.0001") ** (D(t) / 2) for t in band]
    liq = int(2 * INPUT * a * b / (b - a) * D(".99"))
    if not 0 < liq < 2**128:
        raise ValueError("liquidity")
    return (
        pid,
        int(o.digest(b"paper" + d.abi(pid)), 16),
        lo,
        hi,
        0,
        0,
        0,
        0,
        2 * INPUT,
        0,
        liq,
    )


def service_plan(context, row, destination=None):
    position = maintenance.Position(
        row["currency0"],
        row["currency1"],
        row["fee"],
        row["tick_spacing"],
        row["hooks"],
        row["tick_lower"],
        row["tick_upper"],
        int(row["liquidity"]),
        row["opened_at"],
    )
    if destination is None:
        return maintenance.build_claim_fees(context, position, salt=row["salt"])
    lo, hi, floor = destination
    return maintenance.build_recenter(
        context,
        position,
        salt=row["salt"],
        new_tick_lower=lo,
        new_tick_upper=hi,
        zero_for_one=False,
        swap_amount_in=0,
        swap_price_limit=0,
        min_amount_out=0,
        min_liquidity=floor,
    )


def simulate(manager, operator, *, destinations=None):
    report = m.collect(manager, operator=operator)
    if report["status"] != "snapshot_checks_pass":
        raise ValueError("manager checks")
    p = report["permissions"]
    if (
        p["operator_count"] != 1
        or not p["candidate_is_operator"]
        or p["candidate_can_withdraw"]
    ):
        raise ValueError("permissions")
    block = hex(report["block"])

    def call(to, data):
        return o.rpc("eth_call", [{"to": to, "data": data}, block])

    def one(to, sig, *args):
        return o.words(call(to, encode(sig, *args)), 1)[0]

    if one(manager, "priceOracle()") != int(ORACLE, 16):
        raise ValueError("oracle")
    count = one(manager, "openPositionCount()")
    balance = one(d.TOKENS["USDC"], "balanceOf(address)", int(manager, 16))

    def pinned(method, params):
        if method == "eth_getBlockByNumber" and params == ["safe", False]:
            params = [block, False]
        return o.rpc(method, params)

    snap = inventory.collect(manager, rpc=pinned)
    if (
        snap["block_hash"] != report["block_hash"]
        or snap["open_position_count"] != count
    ):
        raise ValueError("inventory mismatch")
    if destinations is None:
        destinations = {}
    if not set(destinations).issubset({r["salt"] for r in snap["positions"]}):
        raise ValueError("unknown position")
    if count:
        ctx = maintenance.Context(
            manager,
            operator,
            inventory.IMPLEMENTATION,
            8453,
            report["block"],
            report["block_hash"],
        )
        checks = []
        for row in snap["positions"]:
            if row["pool_id"] not in {r["pool_id"] for r in report["pools"]}:
                raise ValueError("unknown pool")
            plan = service_plan(ctx, row, destinations.get(row["salt"]))
            checks.append(maintenance.simulate(plan, rpc=o.rpc))
        return {
            "inventory": snap,
            "maintenance": checks,
            "execution_authorized": False,
            "usdc_raw": balance,
        }
    guard(count, balance)
    now = int(o.rpc("eth_getBlockByNumber", [block, False])["timestamp"], 16)
    prices = {}
    for name, dec in [("ETH", 18), ("cbBTC", 8), ("USDC", 6)]:
        f = o.read_feed(ORACLE, d.TOKENS[name], block, now)
        if not f["usable"]:
            raise ValueError("feed")
        prices[name] = D(f["price_usd"]).scaleb(-dec)
    ids = [r["pool_id"] for r in report["pools"]]
    pools = d.select_pools(json.loads(Path("data/choices.json").read_text()))
    if len(ids) != 7 or set(ids) != {x["pool_id"] for x in pools} | {
        "0x"
        + o.digest(
            d.abi(int(d.TOKENS["USDC"], 16), int(d.TOKENS["USDT"], 16), 4000, 31, 0)
        )
    }:
        raise ValueError("pool set")
    mid = one(ORACLE, "maxMidOffsetBps()")
    rows = []
    legs = []
    for pool in pools:
        pid = pool["pool_id"]
        step = pool["tick_spacing"]
        st = d.decode_state(call(d.MANAGER, d.state_data(pool)), pool["fee"])
        if not int(st["active_liquidity"]):
            raise ValueError("empty")
        i, j = pool["pair"].split("/")
        ref = (prices[i] / prices[j]).ln() / D("1.0001").ln()
        bands = minimum(st["tick"], step) + ranges(st["tick"], step, ref)
        key = [
            int(pool["currency0"], 16),
            int(pool["currency1"], 16),
            pool["fee"],
            step,
            0,
        ]
        checks = []
        for lo, hi in bands:
            try:
                checks.append(m.boolean(one(ORACLE, CHECK, *key, 0, 0, 0, lo, hi)))
            except ValueError as exc:
                if "execution reverted" not in str(exc).lower():
                    raise
                checks.append("revert")
        rows.append(
            {
                "index": ids.index(pid),
                "tick": st["tick"],
                "bands": bands,
                "checks": checks,
            }
        )
        if pool["fee"] == 500 and "USDC" in (i, j) and checks[-1] is True:
            z = i == "USDC"
            out, _ = o.words(call(d.QUOTER, d.quote_data(pool, z, INPUT)), 2)
            legs.append(leg(int(pid, 16), bands[-1], z, out, int(st["sqrt_price_x96"])))
            rows[-1]["quote_raw"] = out
        if pool["pair"] == "USDC/cbBTC" and checks[1] is True:
            single = bid(int(pid, 16), bands[1], st["tick"])
            raw = encode(ALLOC, 32, 1, *single)
            if (
                o.rpc(
                    "eth_call", [{"from": operator, "to": manager, "data": raw}, block]
                )
                != "0x"
            ):
                raise ValueError("bid return")
            rows[-1]["independent_bid"] = "no_revert"
    result = "blocked"
    if len(legs) == 2:
        data = encode(ALLOC, 32, len(legs), *(x for row in legs for x in row))
        ret = o.rpc(
            "eth_call", [{"from": operator, "to": manager, "data": data}, block]
        )
        if ret != "0x":
            raise ValueError("unexpected return")
        result = "no_revert"
    if o.rpc("eth_getBlockByNumber", [block, False])["hash"] != report["block_hash"]:
        raise ValueError("block changed")
    return {
        "block": report["block"],
        "hash": report["block_hash"],
        "positions": count,
        "usdc_raw": balance,
        "mid_bps": mid,
        "rows": rows,
        "allocate": result,
        "execution_authorized": False,
    }


if __name__ == "__main__":
    import sys

    first = Path(".env.operator-address").read_text()
    if first != Path("operator/.env.operator-address").read_text():
        raise SystemExit("operator mismatch")
    cfg = dict(x.split("=", 1) for x in first.splitlines())
    if cfg["GOALSAFE_CHAIN_ID"] != "8453":
        raise SystemExit("wrong chain")
    try:
        print(
            json.dumps(
                simulate(
                    o.address(sys.argv[1]), o.address(cfg["GOALSAFE_OPERATOR_ADDRESS"])
                )
            )
        )
    except (ValueError, KeyError, IndexError, OSError, ArithmeticError) as e:
        raise SystemExit(
            "blocked: "
            + type(e).__name__
            + " line "
            + str(e.__traceback__.tb_next.tb_lineno if e.__traceback__.tb_next else 0)
        ) from None
