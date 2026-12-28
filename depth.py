"""Read-only Base v4 hookless two-way small-notional Quoter measurements.

Run python depth.py. Only data/depth.json is written.
No signing, wallet access, approvals, transactions, or third-party execution.
"""

import hashlib
import json
import re
import time
from datetime import UTC, datetime
from decimal import Decimal, localcontext
from fractions import Fraction
from pathlib import Path

import requests

from market import abi, h
from pool_choices import CHAIN_ID, MANAGER, TOKENS, ZERO, decode_state, pool_id

QUOTER = "0xe1a6c5803e3c44368b171bd680c7d32dfc92ca47"
SIGNATURE = (
    "quoteExactInputSingle(((address,address,uint24,int24,address),bool,uint128,bytes))"
)
PAIRS = ("ETH/USDC", "ETH/cbBTC", "USDC/cbBTC")
ROOT = Path(__file__).resolve().parent
RPC = "https://base.gateway.tenderly.co"
NOTIONALS = (10, 100, 1000)


def rpc(method, params):
    if method not in {"eth_chainId", "eth_getBlockByNumber", "eth_call"}:
        raise ValueError("read only")
    for attempt in range(3):
        response = requests.post(
            RPC,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            timeout=30,
            allow_redirects=False,
        )
        if response.status_code in (429, 502, 503) and attempt < 2:
            time.sleep(attempt + 1)
            continue
        if response.status_code != 200:
            raise ValueError(f"RPC HTTP {response.status_code}")
        body = response.json()
        if body.get("id") != 1 or "result" not in body or "error" in body:
            raise ValueError("RPC rejected: " + json.dumps(body)[:1500])
        return body["result"]
    raise RuntimeError("RPC retries exhausted")


def getter_data(signature):
    if signature not in {"poolManager()", "decimals()"}:
        raise ValueError("unapproved getter")
    return "0x" + h(signature.encode())[:8]


def state_data(pool):
    slot = int(h(abi(int(pool["pool_id"], 16), 6)), 16)
    return "0x" + h(b"extsload(bytes32,uint256)")[:8] + abi(slot, 4).hex()


def decode_words(raw, count):
    if not isinstance(raw, str) or not re.fullmatch(
        r"0x[0-9a-fA-F]{" + str(64 * count) + "}", raw
    ):
        raise ValueError("invalid ABI result")
    return [int(raw[i : i + 64], 16) for i in range(2, len(raw), 64)]


def select_pools(choices):
    if choices["chain_id"] != CHAIN_ID or choices["pool_manager"] != MANAGER:
        raise ValueError("wrong chain or PoolManager")
    selected = []
    for pair in PAIRS:
        for fee in (500, 3000):
            rows = [
                r for r in choices["choices"] if (r["pair"], r["fee"]) == (pair, fee)
            ]
            if len(rows) != 1 or rows[0]["status"] != "verified_initialized_active":
                raise ValueError("missing unique verified selection")
            row = rows[0]
            a, b = pair.split("/")
            if [row["currency0"], row["currency1"]] != [TOKENS[a], TOKENS[b]]:
                raise ValueError("wrong native/token currencies")
            if len(row["pools"]) != 1 or row["hooks_required"] != ZERO:
                raise ValueError("ambiguous or hooked selection")
            p = row["pools"][0]
            expected = pool_id(
                row["currency0"], row["currency1"], fee, p["tick_spacing"]
            )
            if (
                p["hooks"] != ZERO
                or p["pool_id"] != expected
                or not p["initialized"]
                or int(p["active_liquidity"]) <= 0
            ):
                raise ValueError("invalid pool evidence")
            selected.append({**row, **p})
    return selected


def quote_data(pool, zero_for_one, amount):
    if (
        type(zero_for_one) is not bool
        or type(amount) is not int
        or not 0 < amount < 2**128
    ):
        raise ValueError("invalid direction or uint128 amount")
    return (
        "0x"
        + h(SIGNATURE.encode())[:8]
        + abi(
            32,
            int(pool["currency0"], 16),
            int(pool["currency1"], 16),
            pool["fee"],
            pool["tick_spacing"],
            0,
            int(zero_for_one),
            amount,
            256,
            0,
        ).hex()
    )


def number(value):
    with localcontext() as ctx:
        ctx.prec = 60
        return format(Decimal(value.numerator) / Decimal(value.denominator), "f")


def spot_raw(state, zero_for_one):
    sqrt = int(state["sqrt_price_x96"])
    if sqrt <= 0:
        raise ValueError("uninitialized pool")
    forward = Fraction(sqrt**2, 2**192)
    return forward if zero_for_one else 1 / forward


def amount_for_notional(notional, price, decimals):
    if notional <= 0 or price <= 0:
        raise ValueError("nonpositive notional or reference price")
    amount = int(Fraction(notional) * 10**decimals / price)
    if not 0 < amount < 2**128:
        raise ValueError("notional outside uint128")
    return amount


def metrics(state, zero_for_one, amount_in, amount_out):
    if amount_in <= 0 or amount_out <= 0:
        raise ValueError("nonpositive quote")
    lp = state["lp_fee"]
    packed = state["protocol_fee"]
    if not 0 <= packed < 2**24 or not 0 <= lp < 1000000:
        raise ValueError("invalid fee state")
    protocol = (packed & 4095) if zero_for_one else (packed >> 12)
    if (packed & 4095) > 1000 or (packed >> 12) > 1000:
        raise ValueError("invalid protocol fee")
    combined = protocol + lp - protocol * lp // 1000000
    ideal = amount_in * spot_raw(state, zero_for_one)
    net = ideal * Fraction(1000000 - combined, 1000000)
    return {
        "lp_fee_pips": lp,
        "protocol_fee_pips": protocol,
        "combined_fee_pips": combined,
        "combined_fee_bps": number(Fraction(combined, 100)),
        "ideal_output_raw_no_fee": number(ideal),
        "ideal_output_raw_after_fee": number(net),
        "fee_input_raw_estimate": number(Fraction(amount_in * combined, 1000000)),
        "total_shortfall_bps": number((1 - amount_out / ideal) * 10000),
        "impact_ex_fee_bps": number((1 - amount_out / net) * 10000),
        "fee_rounding_note": "Analytical fee baseline; residual includes tick-step/input-output integer rounding, not only curve movement.",
    }


def measure_pool(pool, prices, decimals, block, transport):
    quotes = []
    symbols = pool["pair"].split("/")
    for direction in (True, False):
        token_in, token_out = symbols if direction else symbols[::-1]
        for notional in NOTIONALS:
            amount = amount_for_notional(notional, prices[token_in], decimals[token_in])
            data = quote_data(pool, direction, amount)
            row = {
                "zero_for_one": direction,
                "token_in": token_in,
                "token_out": token_out,
                "notional_usdc_equivalent_target": notional,
                "notional_usdc_equivalent_actual": number(
                    Fraction(amount, 10 ** decimals[token_in]) * prices[token_in]
                ),
                "amount_in_raw": str(amount),
                "call_data": data,
                "call_to": QUOTER,
                "call_block": block,
                "full_input_consumption_verified": False,
            }
            try:
                raw = transport("eth_call", [{"to": QUOTER, "data": data}, block])
                row["raw_result"] = raw
                out, gas = decode_words(raw, 2)
                row.update(metrics(pool["state"], direction, amount, out))
                row.update(
                    status="quoted",
                    amount_out_raw=str(out),
                    gas_estimate=gas,
                    amount_in=number(Fraction(amount, 10 ** decimals[token_in])),
                    amount_out=number(Fraction(out, 10 ** decimals[token_out])),
                )
            except (ValueError, requests.RequestException) as exc:
                row.update(status="error", error=str(exc))
            quotes.append(row)
    return quotes


def collect(choices, transport=rpc):
    pools = select_pools(choices)
    if int(transport("eth_chainId", []), 16) != CHAIN_ID:
        raise ValueError("wrong RPC chain")
    head = transport("eth_getBlockByNumber", ["safe", False])
    block = head["number"]
    int(block, 16)
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", head["hash"]):
        raise ValueError("bad block hash")
    getter = getter_data("poolManager()")
    raw_manager = transport("eth_call", [{"to": QUOTER, "data": getter}, block])
    if decode_words(raw_manager, 1) != [int(MANAGER, 16)]:
        raise ValueError("Quoter PoolManager mismatch")
    decimals = {"ETH": 18}
    decimal_evidence = {}
    for symbol, expected in (("USDC", 6), ("cbBTC", 8)):
        data = getter_data("decimals()")
        raw = transport("eth_call", [{"to": TOKENS[symbol], "data": data}, block])
        decoded = decode_words(raw, 1)[0]
        if decoded != expected:
            raise ValueError("unexpected token decimals")
        decimals[symbol] = decoded
        decimal_evidence[symbol] = {
            "address": TOKENS[symbol],
            "call_data": data,
            "raw_result": raw,
            "decimals": decoded,
        }
    for p in pools:
        data = state_data(p)
        raw = transport("eth_call", [{"to": MANAGER, "data": data}, block])
        state = decode_state(raw, p["fee"])
        if not state["initialized"] or int(state["active_liquidity"]) <= 0:
            raise ValueError("selected pool is not active at snapshot")
        p["state"] = {**state, "raw_result": raw, "call_data": data}
    eth_ref = next(p for p in pools if p["pair"] == "ETH/USDC" and p["fee"] == 3000)
    btc_ref = next(p for p in pools if p["pair"] == "USDC/cbBTC" and p["fee"] == 500)
    prices = {
        "USDC": Fraction(1),
        "ETH": spot_raw(eth_ref["state"], True) * 10**12,
        "cbBTC": spot_raw(btc_ref["state"], False) * 100,
    }
    rows = []
    for p in pools:
        rows.append(
            {
                **{
                    k: p[k]
                    for k in (
                        "pair",
                        "fee",
                        "pool_id",
                        "tick_spacing",
                        "hooks",
                        "currency0",
                        "currency1",
                        "state",
                    )
                },
                "quotes": measure_pool(p, prices, decimals, block, transport),
            }
        )
    if transport("eth_getBlockByNumber", [block, False])["hash"] != head["hash"]:
        raise ValueError("snapshot block changed")
    quotes = [q for p in rows for q in p["quotes"]]
    return {
        "chain_id": CHAIN_ID,
        "rpc": RPC,
        "read_only": True,
        "block": int(block, 16),
        "block_hash": head["hash"],
        "block_timestamp": int(head["timestamp"], 16),
        "snapshot_tag": "safe",
        "block_time_utc": datetime.fromtimestamp(
            int(head["timestamp"], 16), UTC
        ).isoformat(),
        "quoter": QUOTER,
        "pool_manager": MANAGER,
        "quote_signature": SIGNATURE,
        "quoter_manager_evidence": {"call_data": getter, "raw_result": raw_manager},
        "token_decimals": {**decimals},
        "token_decimals_evidence": decimal_evidence,
        "choices_source": "data/choices.json",
        "choices_source_block": choices["block"],
        "notionals_usdc_equivalent": list(NOTIONALS),
        "reference_prices_usdc": {s: number(v) for s, v in prices.items()},
        "reference_pools": {"ETH": eth_ref["pool_id"], "cbBTC": btc_ref["pool_id"]},
        "reference_note": "Common spot-derived USDC equivalent inputs, floored to token units. USDC=1 is a denomination assumption, not a USD oracle or peg verification.",
        "method": "Independent exact-input single-pool eth_call quotes in both directions, empty hookData, fixed numerical block; pre-swap storage spot benchmark. Combined fee pips=P+L-floor(P*L/1e6); total bps=(1-out/(in*spot))*1e4; ex-fee impact bps=(1-out/(in*spot*(1-fee/1e6)))*1e4.",
        "quote_count": len(quotes),
        "successful_quote_count": sum(q["status"] == "quoted" for q in quotes),
        "sources": [
            "https://docs.uniswap.org/contracts/v4/deployments#base-8453",
            "https://github.com/Uniswap/v4-periphery/blob/main/src/interfaces/IV4Quoter.sol",
            "https://github.com/Uniswap/v4-core/blob/main/src/libraries/ProtocolFeeLibrary.sol",
        ],
        "limitations": [
            "Small sampled notionals, not maximum depth/TVL, profitability or an entry/exit approval.",
            "Quoter returns output and gas only, not consumed input: full input consumption is not independently proven. Residual may include unspent input if a price limit is reached.",
            "Ex-fee residual includes integer rounding; fee input estimate is analytical, not observed tick-by-tick fee accounting.",
            "Each direction starts from the same unmodified snapshot; these are not sequential round-trip quotes.",
            "No gas cost in USD, MEV, future slippage, oracle freshness or personal-manager eligibility verified.",
            "Official public deployment address and poolManager getter checked; runtime bytecode not independently audited.",
            "No wallets, private configuration, signatures, transactions, approvals, MCP or external programs executed.",
        ],
        "pools": rows,
    }


if __name__ == "__main__":
    source = (ROOT / "data/choices.json").read_bytes()
    result = collect(json.loads(source))
    result["choices_source_sha256"] = hashlib.sha256(source).hexdigest()
    (ROOT / "data/depth.json").write_text(json.dumps(result, indent=2) + "\n")
    print("block", result["block"], result["block_hash"])
    print("quotes", result["successful_quote_count"], "/", result["quote_count"])
    for pool in result["pools"]:
        for quote in pool["quotes"]:
            print(
                pool["pair"],
                pool["fee"],
                quote["token_in"],
                quote["notional_usdc_equivalent_target"],
                quote["status"],
                quote.get("impact_ex_fee_bps", quote.get("error")),
            )
