"""Read-only Base manager principal valuation; no keys, signing or file writes.

CLI: python valuation.py [--format json]
Reads only the public address stored as plain text in sibling .env.manager.
API: collect(manager, *, rpc=rpc, max_positions=128) -> JSON-compatible dict.
The injected transport returns JSON-RPC result (not envelope). EIP-1898 required;
all state reads use one safe block hash with requireCanonical, no latest fallback.
Uses inventory.collect and oracle_check's ABI/price/sequencer assessment helpers,
without mutating either module. USD values and raw units are decimal strings.
`principal_usd` excludes unclaimed LP fees; null means incomplete valuation, NOT
zero. `known_principal_usd` is a subtotal only. `total_nav_usd` stays null because
unclaimed fees are not read. No output contains the supplied manager identity.

LP principal uses Uniswap v4 TickMath Q64.96 and SqrtPriceMath burn rounding
(floor), not the rounded current tick. Reference: Uniswap/v4-core libraries
TickMath.sol, SqrtPriceMath.sol; inventory.SOURCE_COMMIT supplies manager ABI.
"""

import argparse
import json
import re
from decimal import Decimal, localcontext
from pathlib import Path

import requests

import inventory as inv
import oracle_check as oc
from pool_choices import TOKENS as CANDIDATES

TOKENS = {s: oc.TOKENS[s] for s in ("ETH", "USDC", "cbBTC")}
TOKENS["USDT"] = CANDIDATES["USDT"]
DECIMALS = {"ETH": 18, "USDC": 6, "cbBTC": 8, "USDT": 6}
Q96 = 2**96
# Canonical TickMath multipliers in Q128.128, indexed by abs(tick)'s bit.
TICK_FACTORS = (
    0xFFFCB933BD6FAD37AA2D162D1A594001,
    0xFFF97272373D413259A46990580E213A,
    0xFFF2E50F5F656932EF12357CF3C7FDCC,
    0xFFE5CACA7E10E4E61C3624EAA0941CD0,
    0xFFCB9843D60F6159C9DB58835C926644,
    0xFF973B41FA98C081472E6896DFB254C0,
    0xFF2EA16466C96A3843EC78B326B52861,
    0xFE5DEE046A99A2A811C461F1969C3053,
    0xFCBE86C7900A88AEDCFFC83B479AA3A4,
    0xF987A7253AC413176F2B074CF7815E54,
    0xF3392B0822B70005940C7A398E4B70F3,
    0xE7159475A2C29B7443B29C7FA6E889D9,
    0xD097F3BDFD2022B8845AD8F792AA5825,
    0xA9F746462D870FDF8A65DC1F90E061E5,
    0x70D869A156D2A1B890BB3DF62BAF32F7,
    0x31BE135F97D08FD981231505542FCFA6,
    0x9AA508B5B7A84E1C677DE54F3E99BC9,
    0x5D6AF8DEDB81196699C329225EE604,
    0x2216E584F5FA1EA926041BEDFE98,
    0x48A170391F7DC42444E8FA2,
)
VIEWS = {
    "priceOracle()": (0, 1),
    "POOL_MANAGER()": (0, 1),
    "balanceOf(address)": (1, 1),
    "decimals()": (0, 1),
    "feeds(address)": (1, 4),
    "feedBounds(address)": (1, 2),
    "latestRoundData()": (0, 5),
    "sequencerUptimeFeed()": (0, 1),
    "sequencerGracePeriod()": (0, 1),
}


def rpc(method, params):
    """Fixed public endpoint, read methods only; errors never echo RPC payloads."""
    if method not in {
        "eth_chainId",
        "eth_getBlockByNumber",
        "eth_getCode",
        "eth_call",
        "eth_getBalance",
    }:
        raise ValueError("read-only RPC")
    response = requests.post(
        oc.RPC,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
        timeout=25,
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ValueError("public RPC HTTP failure")
    body = response.json()
    if body.get("id") != 1 or "result" not in body or "error" in body:
        raise ValueError("public RPC rejected read")
    return body["result"]


def read(target, signature, block, args=(), *, rpc=rpc):
    if signature not in VIEWS or len(args) != VIEWS[signature][0]:
        raise ValueError("unsupported view")
    if any(type(n) is not int or not 0 <= n < 2**256 for n in args):
        raise ValueError("invalid ABI argument")
    data = "0x" + oc.digest(signature.encode())[:8]
    data += "".join(format(n, "064x") for n in args)
    return oc.words(
        rpc("eth_call", [{"to": oc.address(target), "data": data}, block]),
        VIEWS[signature][1],
    )


def sqrt_at_tick(tick):
    """Exact v4 TickMath.getSqrtPriceAtTick, including upward Q96 rounding."""
    if type(tick) is not int or not -887272 <= tick <= 887272:
        raise ValueError("invalid tick")
    ratio = 1 << 128
    for bit, factor in enumerate(TICK_FACTORS):
        if abs(tick) & (1 << bit):
            ratio = ratio * factor >> 128
    if tick > 0:
        ratio = (2**256 - 1) // ratio
    return (ratio >> 32) + bool(ratio % 2**32)


def principal_amounts(liquidity, lower, upper, sqrt_price_x96):
    """Raw token0/token1 burn principal, excluding all fee growth and costs."""
    a, b = sqrt_at_tick(lower), sqrt_at_tick(upper)
    if (
        type(liquidity) is not int
        or not 0 < liquidity < 2**128
        or lower >= upper
        or type(sqrt_price_x96) is not int
        or not sqrt_at_tick(-887272) <= sqrt_price_x96 < sqrt_at_tick(887272)
    ):
        raise ValueError("invalid principal inputs")
    price = min(max(sqrt_price_x96, a), b)
    return ((liquidity << 96) * (b - price) // b) // price, liquidity * (
        price - a
    ) // Q96


def _head_valid(head):
    if not isinstance(head, dict):
        raise TypeError("missing block header")
    for key in ("number", "timestamp"):
        if not isinstance(head.get(key), str) or not re.fullmatch(
            r"0x[0-9a-fA-F]+", head[key]
        ):
            raise ValueError("invalid block header")
    if not isinstance(head.get("hash"), str) or not re.fullmatch(
        r"0x[0-9a-fA-F]{64}", head["hash"]
    ):
        raise ValueError("invalid block hash")


def _feed(oracle, currency, now, block, *, rpc):
    """Reuse oracle_check's assessment, with locally injected pinned ABI reads."""

    def view(signature, args=(), target=oracle):
        return read(target, signature, block, args, rpc=rpc)

    raw = view("feeds(address)", [int(currency, 16)])
    aggregator = oc.as_address(raw[0])
    bounds = tuple(
        oc.signed(n) for n in view("feedBounds(address)", [int(currency, 16)])
    )
    args = {
        "aggregator": aggregator,
        "heartbeat": raw[1],
        "feed_decimals": raw[2],
        "now": now,
        "bounds": bounds,
    }
    reasons = []
    if aggregator != oc.ZERO:
        rid, answer, started, updated, answered = view(
            "latestRoundData()", target=aggregator
        )
        args.update(answer=oc.signed(answer), updated_at=updated)
        if view("decimals()", target=aggregator)[0] != raw[2]:
            reasons.append("cached_feed_decimals_mismatch")
        if rid == 0 or answered < rid or not 0 < started <= updated <= now:
            reasons.append("incomplete_or_invalid_round")
    result = oc.assess_feed(**args)
    result["reasons"].extend(reasons)
    result["usable"] = not result["reasons"]
    result["token_decimals"] = raw[3]
    return result


def _oracle_feeds(manager, head, block, *, rpc):
    oracle = oc.as_address(read(manager, "priceOracle()", block, rpc=rpc)[0])
    if oracle == oc.ZERO or rpc("eth_getCode", [oracle, block]) == "0x":
        raise ValueError("missing wired oracle")
    if (
        oc.as_address(read(oracle, "POOL_MANAGER()", block, rpc=rpc)[0])
        != inv.POOL_MANAGER
    ):
        raise ValueError("oracle pool manager mismatch")
    now = int(head["timestamp"], 16)
    seq = oc.as_address(read(oracle, "sequencerUptimeFeed()", block, rpc=rpc)[0])
    seq_ok = True
    if seq != oc.ZERO:
        raw = read(seq, "latestRoundData()", block, rpc=rpc)
        grace = read(oracle, "sequencerGracePeriod()", block, rpc=rpc)[0]
        seq_ok = oc.assess_sequencer(oc.signed(raw[1]), raw[2], now, grace)
    feeds = {}
    for symbol, currency in TOKENS.items():
        row = _feed(oracle, currency, now, block, rpc=rpc)
        if row["usable"] and row["token_decimals"] != DECIMALS[symbol]:
            raise ValueError("oracle token decimals mismatch")
        if not seq_ok:
            row["usable"] = False
            row["reasons"].append("sequencer_guard_failed")
        feeds[symbol] = row
    return feeds, {"passes": seq_ok, "gate_skipped": seq == oc.ZERO}


def _lp_positions(snapshot, block, *, rpc):
    amounts = dict.fromkeys(TOKENS, 0)
    rows = []
    by_address = {a: s for s, a in TOKENS.items()}
    prices = {}
    for p in snapshot["positions"]:
        row = {"salt": p["salt"], "pool_id": p["pool_id"], "status": "valued_principal"}
        pid = p["pool_id"]
        if pid not in prices:
            slot = int(oc.digest(bytes.fromhex(pid[2:]) + (6).to_bytes(32, "big")), 16)
            word = oc.words(
                inv.read(inv.POOL_MANAGER, "extsload(bytes32)", block, [slot], rpc=rpc),
                1,
            )[0]
            tick = (word >> 160) % 2**24
            tick = tick - 2**24 if tick >= 2**23 else tick
            if tick != p["current_tick"] or word >> 232 or word >> 208 != p["fee"]:
                raise ValueError("pool state inconsistent with inventory")
            prices[pid] = word % 2**160
        raw = principal_amounts(
            int(p["liquidity"]), p["tick_lower"], p["tick_upper"], prices[pid]
        )
        symbols = [by_address.get(p["currency0"]), by_address.get(p["currency1"])]
        for symbol, amount in zip(symbols, raw):
            if symbol is not None:
                amounts[symbol] += amount
        if None in symbols:
            row.update(status="unsupported_currency", principal_usd=None)
        rows.append(
            {
                **row,
                "symbols": symbols,
                "principal_raw": list(map(str, raw)),
                "sqrt_price_x96": str(prices[pid]),
            }
        )
    return amounts, rows


def _usd(raw, symbol, feeds):
    # Absent exposure is known zero, even when a feed cannot value nonzero assets.
    if raw == 0:
        return Decimal(0)
    if not feeds[symbol]["usable"]:
        return None
    return Decimal(raw).scaleb(-DECIMALS[symbol]) * Decimal(feeds[symbol]["price_usd"])


def _text_decimal(number):
    if number is None:
        return None
    return (
        format(number, "f").rstrip("0").rstrip(".")
        if "." in format(number, "f")
        else format(number, "f")
    )


def _value_assets(free, lp, positions, feeds):
    with localcontext() as ctx:
        ctx.prec = 200
        assets, free_values, lp_values = {}, [], []
        for symbol in TOKENS:
            f, p = _usd(free[symbol], symbol, feeds), _usd(lp[symbol], symbol, feeds)
            free_values.append(f)
            lp_values.append(p)
            assets[symbol] = {
                "decimals": DECIMALS[symbol],
                "free_raw": str(free[symbol]),
                "lp_principal_raw": str(lp[symbol]),
                "free_units": format(
                    Decimal(free[symbol]).scaleb(-DECIMALS[symbol]), "f"
                ),
                "lp_principal_units": format(
                    Decimal(lp[symbol]).scaleb(-DECIMALS[symbol]), "f"
                ),
                "price_usd": feeds[symbol]["price_usd"]
                if feeds[symbol]["usable"]
                else None,
                "free_usd": _text_decimal(f),
                "lp_principal_usd": _text_decimal(p),
                "oracle": feeds[symbol],
            }
        unsupported = any(p["status"] == "unsupported_currency" for p in positions)
        for p in positions:
            if p["status"] == "unsupported_currency":
                continue
            values = [
                _usd(int(raw), s, feeds)
                for raw, s in zip(p["principal_raw"], p["symbols"])
            ]
            p["principal_usd"] = (
                _text_decimal(sum(values, Decimal(0))) if None not in values else None
            )
            if p["principal_usd"] is None:
                p["status"] = "unpriced_principal"
        free_total = sum(free_values, Decimal(0)) if None not in free_values else None
        lp_total = (
            sum(lp_values, Decimal(0))
            if None not in lp_values and not unsupported
            else None
        )
        total = (
            free_total + lp_total
            if free_total is not None and lp_total is not None
            else None
        )
        known = sum((x for x in free_values + lp_values if x is not None), Decimal(0))
        return {
            "status": "complete" if total is not None else "partial",
            "assets": assets,
            "free_usd": _text_decimal(free_total),
            "lp_principal_usd": _text_decimal(lp_total),
            "principal_usd": _text_decimal(total),
            "known_principal_usd": _text_decimal(known),
        }


def collect(manager, *, rpc=rpc, max_positions=128):
    """Complete principal snapshot or partial unpriced exposure; failed reads raise.

    Only the explicit manager's native/ERC20 free balances are valued, NOT its
    owner/operator accounts. Unsupported LP currency blocks the overall total.
    Oracle health gates USD pricing, not authorization or pool eligibility.
    No retries, global patches, file writes, caller inference or secret access.
    """
    manager = oc.address(manager)
    if manager in (oc.ZERO, inv.IMPLEMENTATION):
        raise ValueError("explicit manager clone required")
    if type(max_positions) is not int or not 1 <= max_positions <= 128:
        raise ValueError("position limit must be 1..128")
    if int(rpc("eth_chainId", []), 16) != 8453:
        raise ValueError("wrong chain")
    head = rpc("eth_getBlockByNumber", ["safe", False])
    _head_valid(head)
    block = {"blockHash": head["hash"], "requireCanonical": True}

    def pinned(method, params):
        # inventory's standalone safe selection is bound to this same header.
        if method == "eth_getBlockByNumber" and params == ["safe", False]:
            return head.copy()
        if method in {"eth_getCode", "eth_getBalance", "eth_call"}:
            if params[-1] not in (head["number"], block):
                raise ValueError("unpinned state read")
            params = [*params[:-1], block.copy()]
        elif method not in {"eth_chainId", "eth_getBlockByNumber"}:
            raise ValueError("read-only snapshot")
        return rpc(method, params)

    snapshot = inv.collect(manager, rpc=pinned, max_positions=max_positions)
    feeds, sequencer = _oracle_feeds(manager, head, block, rpc=pinned)
    balance = pinned("eth_getBalance", [manager, block])
    if not isinstance(balance, str) or not re.fullmatch(
        r"0x[0-9a-fA-F]{1,64}", balance
    ):
        raise ValueError("invalid native balance")
    free = {"ETH": int(balance, 16)}
    for symbol, currency in TOKENS.items():
        if symbol == "ETH":
            continue
        if read(currency, "decimals()", block, rpc=pinned)[0] != DECIMALS[symbol]:
            raise ValueError("token decimals mismatch")
        free[symbol] = read(
            currency, "balanceOf(address)", block, [int(manager, 16)], rpc=pinned
        )[0]
    lp, positions = _lp_positions(snapshot, block, rpc=pinned)
    valuation = _value_assets(free, lp, positions, feeds)
    final = rpc("eth_getBlockByNumber", [head["number"], False])
    _head_valid(final)
    if any(final[k] != head[k] for k in ("number", "hash", "timestamp")):
        raise ValueError("snapshot block changed")
    return {
        **valuation,
        "chain_id": 8453,
        "snapshot_tag": "safe",
        "block": int(head["number"], 16),
        "block_hash": head["hash"],
        "block_timestamp": int(head["timestamp"], 16),
        "read_only": True,
        "live_authorized": False,
        "identities_redacted": True,
        "can_withdraw": None,
        "open_position_count": snapshot["open_position_count"],
        "positions": positions,
        "sequencer": sequencer,
        "fees": {"status": "unknown", "usd": None, "included_in_principal": False},
        "total_nav_usd": None,
        "inventory_source_commit": snapshot["source_commit"],
        "limitations": [
            "Principal only, unclaimed fees unknown; total NAV is not established.",
            "Claimed fees already in free balances cannot be separated from deposits.",
            "Burn-floor principal before protocol fees, gas, slippage; not exit proceeds.",
            "Only manager ETH/USDC/cbBTC/USDT balances; operator gas wallet excluded.",
            "USDT address is the project's existing candidate, not an issuer attestation.",
            "Wired oracle reads are not independent prices, source audit or spot-deviation checks.",
            "Unknown LP currencies and unusable nonzero-price exposures block principal total.",
            "Clone checks do not prove factory origin, permissions or ability to withdraw.",
            "One safe block only; no continuous monitor, execution or new authorization.",
        ],
    }


def render_text(report):
    if report["status"] == "error":
        return "Оценка не получена: ошибка публичного чтения или входных данных. Адрес скрыт."

    def show(value):
        return "неизвестно" if value is None else value

    lines = [
        "GoalSafe Base. Только чтение. Адрес скрыт.",
        f"Блок safe: {report['block']}. Хеш: {report['block_hash']}.",
        f"Открытых позиций: {report['open_position_count']}. Статус principal: {report['status']}.",
    ]
    for symbol, row in report["assets"].items():
        lines.append(
            f"{symbol}: свободно {row['free_units']}; principal в LP {row['lp_principal_units']}; цена USD {show(row['price_usd'])}."
        )
    lines.extend(
        [
            f"Свободные остатки USD: {show(report['free_usd'])}.",
            f"Principal LP USD: {show(report['lp_principal_usd'])}.",
            f"Свободные плюс principal USD: {show(report['principal_usd'])}.",
            f"Известный оценённый подытог USD: {report['known_principal_usd']} (не полный NAV).",
            "Комиссии LP: неизвестны; не включены. Полный NAV: неизвестен.",
            "Газ, проскальзывание, комиссии протокола и право вывода не оценены.",
            "USDT — существующий адрес-кандидат проекта, не подтверждение эмитента.",
        ]
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manager-file", type=Path, default=Path(__file__).with_name(".env.manager")
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        result = collect(oc.address(args.manager_file.read_text().strip()))
    except (
        ValueError,
        KeyError,
        TypeError,
        OSError,
        ArithmeticError,
        requests.RequestException,
    ):
        result = {
            "status": "error",
            "reason": "public_read_failed_or_invalid_input",
            "read_only": True,
            "live_authorized": False,
        }
    print(
        json.dumps(result, ensure_ascii=False, indent=2)
        if args.format == "json"
        else render_text(result)
    )
    return 0 if result["status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
