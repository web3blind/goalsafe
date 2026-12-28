"""Read-only verified execution subset, NOT approval counts or investment returns.

summary(db, value) -> {'x': [OE, OB, CE, CB, RE, RB] | None, 'd': None}.
x counts successful settled executions joined by digest, transaction nonce and
journal identity; O/C/R = OPEN/CLAIM/RECENTER, E/B = ETH/USDC or USDC/cbBTC.
Counts are an EXACT VERIFIED SUBSET, not totals: unknown pairs and malformed
legacy records are omitted. OPEN pair requires the current trusted valuation's
pool_id+symbols (historical OPEN mandates do not archive currencies). No AI
causality is claimed: intents archive no ai_decision ID. HOLD is not an execution.
x=None means unavailable/schema mismatch/over budget, not zero executions.

'd' reserves observable USD delta versus a frozen pre-decision token basket;
None means UNAVAILABLE, never zero. It intentionally stays None in this schema:
mandates store expected balances/ranges, not actual pre/post holdings; observations
store principal, not complete NAV or a complete external-flow/fee ledger. Current
marks or portfolio growth cannot establish a decision's return. Gas paid is wei,
order principal is a funding cap in USDC raw units, neither is profit. CLAIM is an
execution count only, never a fee amount or an investment return.

Future evidence must persist decision ID -> intent digest, chain/manager/operator,
canonical pre/post and evaluation block hash/time, all free+LP token raw amounts
and decimals, salt/pool/range/liquidity, same-scope usable USD marks, unclaimed and
claimed fees, complete external deposits/withdrawals with event IDs and token
amounts, and actual gas/protocol costs (including operator wallet). Freeze the
pre-decision basket once; mark both baskets at the SAME evaluation prices;
report observed delta separately from flow-adjusted/net return and attribution.
Missing flows/fees must keep net performance null. No schema writes here.

Hard limits: at most 256 joined successful rows, payload <=65536 UTF-8 bytes,
fixed six counts <=256, compact JSON <=43 bytes. Exceeding row budget returns
unavailable rather than a truncated total. Trusted caller supplies one validated
valuation and its owning journal; no RPC, secrets, files, imports with I/O,
transaction management or global connection changes. This reads journal evidence,
not an independent chain re-verification. SQLite read failures return unavailable.
"""

import json
import re
import sqlite3

ACTIONS = ("OPEN", "CLAIM", "RECENTER")
PAIRS = (("ETH", "USDC"), ("USDC", "cbBTC"))
ADDRESSES = {
    "0x" + "0" * 40: "ETH",
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": "USDC",
    "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf": "cbBTC",
}


def _hex(value, size):
    return (
        isinstance(value, str)
        and re.fullmatch(r"0x[0-9a-f]{" + str(size * 2) + "}", value) is not None
    )


def _load(text):
    def unique(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    if not isinstance(text, str) or len(text.encode("utf-8")) > 65536:
        raise ValueError("payload budget")
    return json.loads(text, object_pairs_hook=unique)


def _pair(mandate, transaction, value):
    if mandate["action"] == "OPEN":
        leg = mandate["approved_leg"]
        expected = mandate["expected_position"]
        if any(leg[k] != expected[k] for k in ("pool_id", "salt")):
            return None
        if not all(_hex(leg[k], 32) for k in ("pool_id", "salt")):
            return None
        pairs = {
            tuple(row["symbols"])
            for row in value.get("positions", [])
            if row["pool_id"] == leg["pool_id"]
        }
        return next(iter(pairs)) if len(pairs) == 1 else None
    data = transaction["data"]
    if not isinstance(data, str) or re.fullmatch(r"0x[0-9a-f]+", data) is None:
        return None
    salt = "0x" + data[10:74]
    if not _hex(salt, 32):
        return None
    rows = [r for r in mandate["prior_positions"] if r["salt"] == salt]
    if len(rows) != 1 or not _hex(rows[0]["pool_id"], 32):
        return None
    return tuple(ADDRESSES[rows[0][k]] for k in ("currency0", "currency1"))


def summary(db, value):
    """Return bounded JSON-safe evidence; never creates/commits/changes tables."""
    unavailable = {"x": None, "d": None}
    if not isinstance(value, dict) or value.get("status") != "complete":
        return unavailable
    now = value.get("block_timestamp")
    if type(now) is not int or now < 0 or value.get("chain_id") != 8453:
        return unavailable
    try:
        identities = db.execute(
            "SELECT manager,operator FROM controller_identity WHERE singleton=1"
        ).fetchall()
        if len(identities) != 1 or not all(_hex(a, 20) for a in identities[0]):
            return unavailable
        identity = tuple(identities[0])
        rows = db.execute(
            "SELECT CASE WHEN length(CAST(i.payload AS BLOB))<=65536 "
            "THEN i.payload ELSE NULL END,i.created,o.digest,o.nonce,o.created,o.confirmed "
            "FROM controller_intents i JOIN orders o ON i.digest=o.digest "
            "WHERE i.stage='settled' AND o.success=1 AND o.confirmed IS NOT NULL "
            "ORDER BY o.confirmed DESC,o.digest LIMIT 257"
        ).fetchall()
    except sqlite3.Error:
        return unavailable
    if len(rows) > 256:
        return unavailable
    counts = [0] * 6
    seen = set()
    for text, created, digest, nonce, ordered, confirmed in rows:
        try:
            if (
                not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                or digest in seen
                or any(
                    type(n) is not int or n < 0
                    for n in (created, nonce, ordered, confirmed)
                )
                or not created <= ordered <= confirmed <= now
            ):
                continue
            payload = _load(text)
            m, tx = payload["mandate"], payload["transaction"]
            action = m["action"]
            if (
                action not in ACTIONS
                or m.get("complete") is not True
                or m.get("chain_id") != 8453
                or (m.get("manager"), m.get("operator")) != identity
                or type(tx["nonce"]) is not int
                or tx["nonce"] != nonce
            ):
                continue
            pair = _pair(m, tx, value)
            if pair not in PAIRS:
                continue
            counts[ACTIONS.index(action) * 2 + PAIRS.index(pair)] += 1
            seen.add(digest)
        except (ValueError, KeyError, TypeError, IndexError, RecursionError):
            continue
    return {"x": counts, "d": None}
