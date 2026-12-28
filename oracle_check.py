"""Public Base reads only; no wallet, manager inference, signing or MCP.

Run: python oracle_check.py
Writes only data/oracle_check.json, after a block-hash consistency check.
A passing shared oracle spot guard is NOT personal-manager pool eligibility.
"""

import hashlib
import json
import re
from datetime import UTC, datetime
from decimal import Decimal, localcontext
from pathlib import Path
from typing import Any

import requests
from Crypto.Hash import keccak

ROOT = Path(__file__).resolve().parent
RPC = "https://mainnet.base.org"
ZERO = "0x" + "0" * 40
REPO_COMMIT = "ed4f5c31a22c344c444192903b6026f142ec27c4"
SOURCE_ROOT = (
    "https://raw.githubusercontent.com/dao-envelop/uni-smart-wallet/"
    + REPO_COMMIT
    + "/"
)
TOKENS = {
    "ETH": ZERO,
    "cbBTC": "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf",
    "USDC": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
}
EXTRAS = ("DRV", "USDT", "cbHYPE", "ETHFI")
READ_SIGNATURES = {
    "feeds(address)",
    "feedBounds(address)",
    "latestRoundData()",
    "decimals()",
    "POOL_MANAGER()",
    "maxDeviationBps()",
    "maxSpotDeviationBps()",
    "maxMidOffsetBps()",
    "sequencerUptimeFeed()",
    "sequencerGracePeriod()",
    "MAX_POOLS()",
    "ORACLE_TYPE()",
    "PROTOCOL_FEE_BPS()",
    "check((address,address,uint24,int24,address),bool,uint256,uint256)",
}


def digest(data):
    return keccak.new(digest_bits=256, data=data).hexdigest()


def address(s):
    if not isinstance(s, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", s):
        raise ValueError("invalid address")
    return s.lower()


def words(value, count):
    if not isinstance(value, str) or not re.fullmatch(
        r"0x[0-9a-fA-F]{" + str(64 * count) + "}", value
    ):
        raise ValueError("invalid ABI result")
    return [int(value[i : i + 64], 16) for i in range(2, len(value), 64)]


def signed(n):
    return n - 2**256 if n >= 2**255 else n


def as_address(n):
    if n >= 2**160:
        raise ValueError("noncanonical ABI address")
    return "0x" + format(n, "040x")


def rpc(method, params):
    if method not in {"eth_chainId", "eth_getBlockByNumber", "eth_getCode", "eth_call"}:
        raise ValueError("read only")
    response = requests.post(
        RPC,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        },
        timeout=25,
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ValueError(f"RPC HTTP {response.status_code}")
    data = response.json()
    if data.get("id") != 1 or "result" not in data or "error" in data:
        raise ValueError("RPC rejection: " + str(data.get("error"))[:300])
    return data["result"]


def read(to, signature, block, args=(), count=1):
    if signature not in READ_SIGNATURES:
        raise ValueError("not an approved view selector")
    payload = digest(signature.encode())[:8] + "".join(
        (n % 2**256).to_bytes(32, "big").hex() for n in args
    )
    return words(
        rpc("eth_call", [{"to": address(to), "data": "0x" + payload}, block]), count
    )


def assess_feed(
    *,
    aggregator,
    heartbeat,
    feed_decimals,
    answer=None,
    updated_at=None,
    now,
    bounds=(0, 0),
):
    reasons = []
    if address(aggregator) == ZERO:
        reasons.append("unconfigured")
    if answer is None or answer <= 0:
        reasons.append("nonpositive_or_missing_answer")
    age = None if not updated_at else now - updated_at
    if not updated_at or updated_at > now:
        reasons.append("invalid_timestamp")
    elif age > heartbeat:
        reasons.append("stale")
    if answer is not None:
        if bounds[0] and answer <= bounds[0]:
            reasons.append("at_or_below_cached_min")
        if bounds[1] and answer >= bounds[1]:
            reasons.append("at_or_above_cached_max")
    if not 0 <= feed_decimals <= 36 or heartbeat < 0:
        reasons.append("invalid_configuration")
    with localcontext() as ctx:
        ctx.prec = 100  # Preserve all int256 answer digits, not Decimal's default 28.
        price = (
            format(Decimal(answer).scaleb(-feed_decimals), "f")
            if answer is not None and 0 <= feed_decimals <= 36
            else None
        )
    return {
        "usable": not reasons,
        "reasons": reasons,
        "age_seconds": age,
        "price_usd": price,
    }


def assess_sequencer(answer, started_at, now, grace):
    return answer == 0 and 0 < started_at <= now and now - started_at > grace


def pool_eligibility(feeds, sequencer_ok, oracle_spot):
    if not all(x["usable"] for x in feeds) or not sequencer_ok or oracle_spot is False:
        status = "blocked"
    elif oracle_spot is None:
        status = "unknown"
    else:
        status = "passes"
    return {
        "public_oracle_spot_status": status,
        "manager_eligible": None,
        "live_authorized": False,
        "manager_reason": "No personal manager supplied; fixed pool list and permissions unknown",
    }


def extra_candidates(data):
    result = {
        s: {
            "addresses": [],
            "identity": "unverified",
            "source": "data/base.json pool labels (not issuer evidence)",
        }
        for s in EXTRAS
    }
    for pool in data.get("data", []):
        labels = pool.get("attributes", {}).get("name", "").split(" / ")
        if len(labels) != 2:
            continue
        for label, side in zip(labels, ("base_token", "quote_token")):
            symbol = label.split()[0] if label.split() else ""
            if symbol not in result:
                continue
            token_id = (
                pool.get("relationships", {})
                .get(side, {})
                .get("data", {})
                .get("id", "")
            )
            if not token_id.startswith("base_"):
                continue
            try:
                a = address(token_id[5:])
            except ValueError:
                continue
            result[symbol]["addresses"].append(a)
    for entry in result.values():
        entry["addresses"] = sorted(set(entry["addresses"]))
        if not entry["addresses"]:
            entry["status"] = "address_unavailable_in_local_dataset"
    return result


def get_official_deployment():
    url = SOURCE_ROOT + "deployments/8453.json"
    r = requests.get(url, timeout=25, allow_redirects=False)
    if r.status_code != 200:
        raise ValueError(f"official deployment HTTP {r.status_code}")
    deployment = r.json()
    if deployment["chainId"] != 8453:
        raise ValueError("deployment chain mismatch")
    local = ROOT / "data/contracts.json"
    match = None
    if local.exists():
        source_map = json.loads(local.read_text())["8453"]
        match = all(
            address(source_map[k]) == address(deployment[k])
            for k in ("oracle", "volatileImpl", "poolManager", "lens")
        )
        if not match:
            raise ValueError("official deployment differs from local source-map")
    return deployment, {
        "url": url,
        "sha256": hashlib.sha256(r.content).hexdigest(),
        "local_source_map_matches": match,
    }


def read_feed(oracle, currency, block, now):
    raw = read(oracle, "feeds(address)", block, [int(currency, 16)], 4)
    aggregator = as_address(raw[0])
    lo, hi = read(oracle, "feedBounds(address)", block, [int(currency, 16)], 2)
    bounds = (signed(lo), signed(hi))
    row: dict[str, Any] = {
        "currency": currency,
        "aggregator": aggregator,
        "heartbeat_seconds": raw[1],
        "feed_decimals": raw[2],
        "token_decimals": raw[3],
        "cached_bounds": list(bounds),
    }
    args: dict[str, Any] = {
        "aggregator": aggregator,
        "heartbeat": raw[1],
        "feed_decimals": raw[2],
        "now": now,
        "bounds": bounds,
    }
    if aggregator != ZERO:
        round_id, ans, start, updated, answered = read(
            aggregator, "latestRoundData()", block, count=5
        )
        live_decimals = read(aggregator, "decimals()", block)[0]
        row.update(
            round_id=str(round_id),
            answer=str(signed(ans)),
            started_at=start,
            updated_at=updated,
            answered_in_round=str(answered),
            live_feed_decimals=live_decimals,
        )
        args.update(answer=signed(ans), updated_at=updated)
    row.update(assess_feed(**args))
    if aggregator != ZERO and row["live_feed_decimals"] != raw[2]:
        row["usable"] = False
        row["reasons"].append("cached_feed_decimals_mismatch")
    return row


def block_snapshot():
    # The load-balanced public RPC may advertise a latest block another node lacks.
    # Use the explicit safe head, never mix blocks or retry a partial snapshot.
    return rpc("eth_getBlockByNumber", ["safe", False])


def collect():
    deployment, provenance = get_official_deployment()
    if int(rpc("eth_chainId", []), 16) != 8453:
        raise ValueError("wrong RPC chain")
    head = block_snapshot()
    block, now = head["number"], int(head["timestamp"], 16)
    oracle = address(deployment["oracle"])
    impl = address(deployment["volatileImpl"])
    code_evidence = {}
    for label, target in [("oracle", oracle), ("volatile_implementation", impl)]:
        code = rpc("eth_getCode", [target, block])
        if code == "0x":
            raise ValueError("no deployed bytecode: " + label)
        code_evidence[label] = {
            "address": target,
            "bytecode_keccak256": "0x" + digest(bytes.fromhex(code[2:])),
        }
    params = {
        sig[:-2]: read(oracle, sig, block)[0]
        for sig in (
            "maxDeviationBps()",
            "maxSpotDeviationBps()",
            "maxMidOffsetBps()",
            "sequencerGracePeriod()",
        )
    }
    pool_manager = as_address(read(oracle, "POOL_MANAGER()", block)[0])
    if pool_manager != address(deployment["poolManager"]):
        raise ValueError("oracle pool manager mismatch")
    seq = as_address(read(oracle, "sequencerUptimeFeed()", block)[0])
    sequencer: dict[str, Any] = {"address": seq, "gate_skipped": seq == ZERO}
    if seq == ZERO:
        seq_ok = True
    else:
        r = read(seq, "latestRoundData()", block, count=5)
        seq_ok = assess_sequencer(
            signed(r[1]), r[2], now, params["sequencerGracePeriod"]
        )
        sequencer.update(answer=signed(r[1]), started_at=r[2], updated_at=r[3])
    sequencer["passes"] = seq_ok
    feeds = {
        symbol: read_feed(oracle, currency, block, now)
        for symbol, currency in TOKENS.items()
    }
    base_path = ROOT / "data/base.json"
    extra = extra_candidates(json.loads(base_path.read_text()))
    for entry in extra.values():
        entry["feeds"] = [read_feed(oracle, a, block, now) for a in entry["addresses"]]
    pools = []
    for a, b, fee, spacing in [
        ("ETH", "USDC", 3000, 60),
        ("ETH", "cbBTC", 500, 10),
        ("USDC", "cbBTC", 500, 10),
    ]:
        key = [int(TOKENS[a], 16), int(TOKENS[b], 16), fee, spacing, 0]
        if key[0] >= key[1]:
            raise ValueError("pool currency ordering")
        pool_id = "0x" + digest(b"".join(n.to_bytes(32, "big") for n in key))
        check, error = None, None
        try:
            v = read(
                oracle,
                "check((address,address,uint24,int24,address),bool,uint256,uint256)",
                block,
                key + [1, 0, 0],
            )[0]
            if v not in (0, 1):
                raise ValueError("invalid ABI boolean")
            check = bool(v)
        except (ValueError, requests.RequestException) as exc:
            error = str(exc)
        row = {
            "pair": a + "/" + b,
            "pool_id": pool_id,
            "fee": fee,
            "tick_spacing": spacing,
            "hooks": ZERO,
            "oracle_check_result": check,
            "oracle_check_error": error,
        }
        row.update(pool_eligibility([feeds[a], feeds[b]], seq_ok, check))
        pools.append(row)
    support: dict[str, Any] = {
        sig[:-2]: read(impl, sig, block)[0]
        for sig in ("MAX_POOLS()", "ORACLE_TYPE()", "PROTOCOL_FEE_BPS()")
    }
    support.update(
        personal_manager=None,
        configured_pool_count=None,
        configured_pool_list=None,
        owner=None,
        operators=None,
        note="Public implementation constants only, not a configured personal manager",
        source_url=(
            "https://raw.githubusercontent.com/dao-envelop/uni-smart-wallet/"
            + deployment["commit"]
            + "/src/VolatileLPManager.sol"
        ),
        abi_source="operator/source-map/566-VolatileLPManager.ts (data only)",
        initialize_fields_from_source=[
            "owner",
            "name",
            "descriptor",
            "oracle",
            "pools",
        ],
        pool_key_fields_from_source=[
            "currency0",
            "currency1",
            "fee",
            "tickSpacing",
            "hooks",
        ],
        range_parameters_from_source=["tickLower", "tickUpper"],
        source_constraints="1..MAX_POOLS hookless pools; per-call ranges; not personal configuration",
    )
    if rpc("eth_getBlockByNumber", [block, False])["hash"] != head["hash"]:
        raise ValueError("snapshot block changed")
    return {
        "chain_id": 8453,
        "rpc": RPC,
        "snapshot_tag": "safe",
        "block": int(block, 16),
        "block_hash": head["hash"],
        "block_timestamp": now,
        "block_time_utc": datetime.fromtimestamp(now, UTC).isoformat(),
        "read_only": True,
        "official_deployment": deployment,
        "provenance": provenance,
        "bytecode": code_evidence,
        "oracle_parameters": params,
        "sequencer": sequencer,
        "feeds": feeds,
        "additional_candidates": extra,
        "base_dataset_sha256": hashlib.sha256(base_path.read_bytes()).hexdigest(),
        "pools": pools,
        "implementation_support": support,
        "limitations": [
            "Snapshot only; not a continuous freshness monitor or risk approval.",
            "No personal manager supplied: allowlist, owner/operator and wired oracle unknown.",
            "Shared-oracle check is spot only: no range midpoint, swap or exit simulation.",
            "Additional token labels/identities are unverified, even if a feed exists.",
            "Deployment metadata and live view reads are not a full runtime bytecode/source audit.",
            "No keys, wallet, transactions, configuration changes or MCP execution.",
        ],
    }


if __name__ == "__main__":
    result = collect()
    target = ROOT / "data/oracle_check.json"
    target.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
