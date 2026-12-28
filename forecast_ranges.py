"""Bounded v4 inner-range evidence, never spot/global-growth attribution.

A subrange's cumulative inside growth is a lower historical per-liquidity fee
estimate for any containing range. Both boundaries must exist at the oldest
pin and never be modified in (old,new]; endpoint initialization alone cannot
exclude deletion/reinitialization. RPC log completeness remains a trust assumption,
just as storage correctness does. No claim about guaranteed future income.
"""

import re

import depth
import entry
import oracle_check as oc
import valuation

MODIFY = "0x" + oc.digest(
    b"ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)"
)


def require(ok, reason):
    if not ok:
        raise ValueError("SERVICE_FORECAST_" + reason)


def slot(pool):
    return int(oc.digest(depth.abi(int(pool["pool_id"], 16), 6)), 16)


def load(rpc, head, start, count):
    data = (
        "0x"
        + oc.digest(b"extsload(bytes32,uint256)")[:8]
        + depth.abi(start, count).hex()
    )
    words = oc.words(
        rpc("eth_call", [{"to": depth.MANAGER, "data": data}, entry._pin(head)]),
        count + 2,
    )
    require(words[:2] == [32, count], "STORAGE_INVALID")
    return words[2:]


def changed_boundaries(rpc, pool, heads):
    first, last = (int(h["number"], 16) for h in (heads[0], heads[-1]))
    require(0 < last - first <= 40000, "HISTORY_LIMIT")
    changed, seen, headers = set(), set(), {}
    count = 0
    for start in range(first + 1, last + 1, 1000):
        end = min(start + 999, last)
        rows = rpc(
            "eth_getLogs",
            [
                {
                    "address": depth.MANAGER,
                    "fromBlock": hex(start),
                    "toBlock": hex(end),
                    "topics": [MODIFY, pool["pool_id"]],
                }
            ],
        )
        require(type(rows) is list and len(rows) <= 2000, "LOG_HISTORY_INVALID")
        count += len(rows)
        require(count <= 4000, "LOG_HISTORY_LIMIT")
        for row in rows:
            require(
                isinstance(row, dict)
                and row.get("removed") is False
                and row.get("address", "").lower() == depth.MANAGER.lower()
                and row.get("topics", [])[:2] == [MODIFY, pool["pool_id"]]
                and len(row["topics"]) == 3
                and re.fullmatch(r"0x[0-9a-fA-F]{64}", row["topics"][2]) is not None,
                "LOG_HISTORY_INVALID",
            )
            number = int(row["blockNumber"], 16)
            require(start <= number <= end, "LOG_HISTORY_INVALID")
            key = number, int(row["logIndex"], 16)
            require(key not in seen, "LOG_HISTORY_INVALID")
            seen.add(key)
            if number not in headers:
                h = rpc("eth_getBlockByNumber", [hex(number), False])
                valuation._head_valid(h)
                require(int(h["number"], 16) == number, "LOG_HISTORY_INVALID")
                headers[number] = h["hash"]
            require(row["blockHash"] == headers[number], "HISTORY_REORG")
            lower, upper, _, _ = oc.words(row["data"], 4)
            ticks = [n if n < 2**255 else n - 2**256 for n in (lower, upper)]
            require(-887272 <= ticks[0] < ticks[1] <= 887272, "LOG_HISTORY_INVALID")
            changed.update(ticks)
    # Protect even the empty-log result against a reorg during the query.
    for h in (heads[0], heads[-1]):
        actual = rpc("eth_getBlockByNumber", [h["number"], False])
        require(actual["hash"] == h["hash"], "HISTORY_REORG")
    return changed, {
        "source": "pinned_modify_liquidity_history",
        "from_block_exclusive": first,
        "to_block_inclusive": last,
        "first_hash": heads[0]["hash"],
        "last_hash": heads[-1]["hash"],
        "events_checked": count,
    }


def select(rpc, pool, heads, target):
    changed, continuity = None, None
    base, first = slot(pool), heads[0]

    def initialized(tick):
        ts = int(oc.digest(depth.abi(tick % 2**256, base + 4)), 16)
        return load(rpc, first, ts, 3)[0] % 2**128 > 0

    if all(initialized(t) for t in target):
        changed, continuity = changed_boundaries(rpc, pool, heads)
        if not any(t in changed for t in target):
            return target, continuity
    spacing = pool["tick_spacing"]
    low, high = (target[0] + spacing - 1) // spacing, target[1] // spacing
    require(high >= low and (high >> 8) - (low >> 8) < 64, "BITMAP_LIMIT")
    ticks = []
    for word in range(low >> 8, (high >> 8) + 1):
        ws = int(oc.digest(depth.abi(word % 2**256, base + 5)), 16)
        bits = load(rpc, first, ws, 1)[0]
        while bits:
            bit = (bits & -bits).bit_length() - 1
            compressed = word * 256 + bit
            tick = compressed * spacing
            if low <= compressed <= high:
                ticks.append(tick)
            bits &= bits - 1
    require(len(ticks) >= 2, "BOUNDARY_UNINITIALIZED")
    if changed is None:
        changed, continuity = changed_boundaries(rpc, pool, heads)
    ticks = [t for t in ticks if t not in changed]
    require(len(ticks) >= 2, "BOUNDARY_UNINITIALIZED")
    band = ticks[0], ticks[-1]
    require(all(initialized(t) for t in band), "STORAGE_INVALID")
    return band, continuity


def inside(rpc, pool, head, band, tick):
    base = slot(pool)
    globals_ = load(rpc, head, base + 1, 2)
    outside = []
    for boundary in band:
        ts = int(oc.digest(depth.abi(boundary % 2**256, base + 4)), 16)
        packed, *growth = load(rpc, head, ts, 3)
        require(packed % 2**128 > 0, "BOUNDARY_UNINITIALIZED")
        outside.append(growth)
    below = (
        outside[0]
        if tick >= band[0]
        else [(g - x) % 2**256 for g, x in zip(globals_, outside[0])]
    )
    above = (
        outside[1]
        if tick < band[1]
        else [(g - x) % 2**256 for g, x in zip(globals_, outside[1])]
    )
    return tuple((g - a - b) % 2**256 for g, a, b in zip(globals_, below, above))
