"""Read-only Base v4 pool-key evidence; not an allowlist or issuer attestation.

An indexed pool ID is only a discovery hint. Recover its exact PoolKey by
exhaustively hashing *all* legal positive v4 tick spacings with hook=0; verify
initialization/fee and active liquidity in PoolManager storage at one block.
No fee-to-spacing convention is assumed. Unmatched index hints do not prove
that a pool does not exist. Liquidity is uint128 active L, not TVL or depth.
"""

import argparse
import json
import re
import time
from pathlib import Path

import requests

from market import abi, h

ZERO = "0x" + "0" * 40
CHAIN_ID = 8453
MANAGER = "0x498581ff718922c3f8e6a244956af099b2652b2b"
RPC = "https://base.gateway.tenderly.co"
INDEX = "https://api.dexscreener.com"
TOKENS = {
    "ETH": ZERO,
    "USDC": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    "cbBTC": "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf",
    "DRV": "0x9d0e8f5b25384c7310cb8c6ae32c8fbeb645d083",
    "USDT": "0xfde4c96c8593536e31f229ea8f37b2ada2699bb2",
    "cbHYPE": "0xb200000000000000000000451d033a5000cb479e",
    "ETHFI": "0x6c240dda6b5c336df09a4d011139beaaa1ea2aa2",
}
SELECTIONS = (
    ("ETH", "USDC", 500),
    ("ETH", "USDC", 3000),
    ("ETH", "USDC", 20000),
    ("ETH", "cbBTC", 500),
    ("ETH", "cbBTC", 3000),
    ("USDC", "cbBTC", 500),
    ("USDC", "cbBTC", 3000),
    ("USDC", "cbBTC", 10000),
    ("USDC", "DRV", 4900),
    ("USDC", "USDT", 4000),
    ("USDC", "cbHYPE", 10000),
    ("ETH", "ETHFI", 3000),
)


def address(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
        raise ValueError("invalid address")
    return int(value, 16)


def pool_id(a, b, fee, spacing):
    a, b = sorted((address(a), address(b)))
    if a == b or not 0 <= fee <= 1000000 or not 1 <= spacing <= 32767:
        raise ValueError("invalid static v4 PoolKey")
    return "0x" + h(abi(a, b, fee, spacing, 0))


def rpc(method, params):
    if method not in (
        "eth_chainId",
        "eth_blockNumber",
        "eth_getBlockByNumber",
        "eth_call",
    ):
        raise ValueError("read only")
    for attempt in range(3):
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
        if response.status_code in (429, 502, 503) and attempt < 2:
            time.sleep(2 * (attempt + 1))
            continue
        response.raise_for_status()
        body = response.json()
        if body.get("id") != 1 or "result" not in body or "error" in body:
            raise ValueError(f"RPC failed: {body}")
        return body["result"]
    raise RuntimeError("RPC retries exhausted")


def index_ids(pairs, a, b):
    wanted = {TOKENS[a], TOKENS[b]}
    return {
        p["pairAddress"].lower()
        for p in pairs
        if p.get("chainId") == "base"
        and p.get("dexId") == "uniswap"
        and re.fullmatch(r"0x[0-9a-fA-F]{64}", p.get("pairAddress", ""))
        and {
            p.get("baseToken", {}).get("address", "").lower(),
            p.get("quoteToken", {}).get("address", "").lower(),
        }
        == wanted
    }


def discover_keys(a, b, fee, ids):
    if not ids:
        return []
    return [
        (pid, spacing)
        for spacing in range(1, 32768)
        if (pid := pool_id(TOKENS[a], TOKENS[b], fee, spacing)) in ids
    ]


def decode_state(raw, fee):
    if not re.fullmatch(r"0x[0-9a-fA-F]{384}", raw):
        raise ValueError("bad extsload ABI length")
    offset, count, slot0, fg0, fg1, liquidity = [
        int(raw[i : i + 64], 16) for i in range(2, len(raw), 64)
    ]
    if offset != 32 or count != 4 or liquidity >= 2**128 or slot0 >> 232:
        raise ValueError("bad v4 storage encoding")
    sqrt_price = slot0 % 2**160
    lp_fee = (slot0 >> 208) & (2**24 - 1)
    if sqrt_price and lp_fee != fee:
        raise ValueError("initialized static fee mismatch")
    tick = (slot0 >> 160) & (2**24 - 1)
    if tick >= 2**23:
        tick -= 2**24
    return {
        "initialized": bool(sqrt_price),
        "sqrt_price_x96": str(sqrt_price),
        "tick": tick,
        "lp_fee": lp_fee,
        "protocol_fee": (slot0 >> 184) & (2**24 - 1),
        "active_liquidity": str(liquidity),
        "fee_growth_global0_x128": str(fg0),
        "fee_growth_global1_x128": str(fg1),
    }


def read_state(pid, fee, block):
    slot = int(h(abi(int(pid, 16), 6)), 16)
    data = "0x" + h(b"extsload(bytes32,uint256)")[:8] + abi(slot, 4).hex()
    raw = rpc("eth_call", [{"to": MANAGER, "data": data}, hex(block)])
    return {
        **decode_state(raw, fee),
        "raw": raw,
        "storage_slot": hex(slot),
        "call_data": data,
    }


def choice(a, b, fee, pairs, block):
    ids = index_ids(pairs, a, b)
    pools = []
    for pid, spacing in discover_keys(a, b, fee, ids):
        state = read_state(pid, fee, block)
        pools.append({"pool_id": pid, "tick_spacing": spacing, "hooks": ZERO, **state})
    active = any(p["initialized"] and int(p["active_liquidity"]) > 0 for p in pools)
    status = (
        "verified_initialized_active"
        if active
        else "verified_initialized_no_active_liquidity"
        if any(p["initialized"] for p in pools)
        else "indexed_key_not_initialized"
        if pools
        else "unresolved_index_coverage"
    )
    c0, c1 = sorted((TOKENS[a], TOKENS[b]), key=lambda x: int(x, 16))
    return {
        "pair": a + "/" + b,
        "fee": fee,
        "currency0": c0,
        "currency1": c1,
        "hooks_required": ZERO,
        "status": status,
        "pools": pools,
        "indexed_pair_ids": sorted(ids),
        "issuer_verified": False,
        "manager_authorized": False,
    }


def collect():
    if int(rpc("eth_chainId", []), 16) != CHAIN_ID:
        raise ValueError("wrong chain")
    block = int(rpc("eth_blockNumber", []), 16) - 100
    header = rpc("eth_getBlockByNumber", [hex(block), False])
    if int(header["number"], 16) != block:
        raise ValueError("block mismatch")
    pairs, sources, errors = [], [], []
    # Index queries can be incomplete. Never label an unreturned pool absent.
    for token in TOKENS.values():
        url = INDEX + "/token-pairs/v1/base/" + token
        try:
            response = requests.get(url, timeout=25, allow_redirects=False)
            response.raise_for_status()
            rows = response.json()
            if not isinstance(rows, list):
                raise TypeError("bad index response")
            pairs.extend(rows)
            sources.append({"url": url, "rows": len(rows)})
        except (requests.RequestException, ValueError, TypeError) as exc:
            errors.append({"url": url, "error": str(exc)})
    # Search supplements token-pairs ranking/truncation, not an exhaustive registry.
    for query in ("ETH USDC", "ETH cbBTC"):
        url = INDEX + "/latest/dex/search"
        try:
            response = requests.get(
                url, params={"q": query}, timeout=25, allow_redirects=False
            )
            response.raise_for_status()
            rows = response.json()["pairs"] or []
            pairs.extend(rows)
            sources.append({"url": response.url, "rows": len(rows)})
        except (requests.RequestException, ValueError, KeyError) as exc:
            errors.append({"url": url, "query": query, "error": str(exc)})
    choices = [choice(a, b, fee, pairs, block) for a, b, fee in SELECTIONS]
    if rpc("eth_getBlockByNumber", [hex(block), False])["hash"] != header["hash"]:
        raise ValueError("snapshot block changed")
    return {
        "chain_id": CHAIN_ID,
        "pool_manager": MANAGER,
        "rpc": RPC,
        "block": block,
        "block_hash": header["hash"],
        "block_timestamp": int(header["timestamp"], 16),
        "selection_count": len(choices),
        "manager_authorized": False,
        "issuer_verified": False,
        "tokens_candidate_addresses": TOKENS,
        "token_address_note": "Index-discovered DRV, USDT, cbHYPE, ETHFI are candidates, not verified issuers. Symbols are not identity proofs.",
        "method": "Exhaustive spacing 1..32767 against public indexed IDs for exact currencies/fee/hook=0; then PoolManager extsload mapping slot 6, four words, same block. No spacing inferred from fee.",
        "limitations": [
            "Index coverage is incomplete: unresolved does not mean absent.",
            "Active uint128 L is not TVL, executable depth, or profitability.",
            "No manager address, authorization, token issuer, approvals, oracle freshness or entry/exit execution verified.",
            "No external programs/MCP, wallets, signatures, or transactions executed.",
        ],
        "sources": sources,
        "source_errors": errors,
        "choices": choices,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, default=Path(__file__).parent / "data/choices.json"
    )
    args = parser.parse_args()
    result = collect()
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print("block", result["block"], result["block_hash"])
    for row in result["choices"]:
        print(
            row["pair"],
            row["fee"],
            row["status"],
            [
                (p["tick_spacing"], p["pool_id"], p["active_liquidity"])
                for p in row["pools"]
            ],
        )


if __name__ == "__main__":
    main()
