"""Read-only UniSafe Volatile Base position inventory; no account discovery.

Usage: python inventory.py --manager PUBLIC_ADDRESS [--format json]
Integration: collect(manager, rpc=read_only_rpc, max_positions=128) -> dict;
render_text(snapshot) -> linear Russian text. No files are written.

ABI reference (not a deployed-bytecode audit): dao-envelop/uni-smart-wallet
ed4f5c31a22c344c444192903b6026f142ec27c4, src/BaseLPManager.sol positionOf,
src/abstract/V4PositionManager.sol Position, openSalts, openPositionCount.
"""

import argparse
import json

import requests

import oracle_check as oc

SOURCE_COMMIT = "ed4f5c31a22c344c444192903b6026f142ec27c4"
SOURCE_ROOT = (
    "https://raw.githubusercontent.com/dao-envelop/uni-smart-wallet/"
    + SOURCE_COMMIT
    + "/"
)
# deployments/8453.json at SOURCE_COMMIT; its recorded deployment commit differs.
IMPLEMENTATION = "0x3e861c49e824c06067f9198d8d5f0cb7a2f110d3"
POOL_MANAGER = "0x498581ff718922c3f8e6a244956af099b2652b2b"
CLONE_CODE = (
    "0x363d3d373d3d3d363d73" + IMPLEMENTATION[2:] + "5af43d82803e903d91602b57fd5bf3"
)
VIEWS = {
    "POOL_MANAGER()": (0, 1),
    "openPositionCount()": (0, 1),
    "openSalts(uint256)": (1, 1),
    "positionOf(bytes32)": (1, 9),
    "extsload(bytes32)": (1, 1),
}


def read(target, signature, block, args=(), *, rpc=oc.rpc):
    """Fixed view allowlist, unsigned static arguments, exact result lengths."""
    if signature not in VIEWS or len(args) != VIEWS[signature][0]:
        raise ValueError("unsupported view")
    if any(type(n) is not int or not 0 <= n < 2**256 for n in args):
        raise ValueError("invalid ABI argument")
    data = (
        "0x"
        + oc.digest(signature.encode())[:8]
        + "".join(n.to_bytes(32, "big").hex() for n in args)
    )
    raw = rpc("eth_call", [{"to": oc.address(target), "data": data}, block])
    oc.words(raw, VIEWS[signature][1])
    return raw


def collect(manager, *, rpc=oc.rpc, max_positions=128):
    """Explicit public manager -> complete JSON-compatible snapshot or exception.

    Injectable rpc(method, params) must return JSON-RPC `result`, not its envelope.
    No account/owner lookup. No partial result on failed/inconsistent reads.
    Caller must not interpret `complete` as trading or withdrawal authorization.
    """
    manager = oc.address(manager)
    if manager in (oc.ZERO, IMPLEMENTATION):
        raise ValueError("explicit manager clone required")
    if type(max_positions) is not int or not 1 <= max_positions <= 128:
        raise ValueError("position limit must be 1..128")
    if int(rpc("eth_chainId", []), 16) != 8453:
        raise ValueError("wrong chain")
    head = rpc("eth_getBlockByNumber", ["safe", False])
    block = head["number"]
    code = rpc("eth_getCode", [manager, block])
    if not isinstance(code, str) or code.lower() != CLONE_CODE:
        raise ValueError("not exact official volatile clone")

    def view(signature, args=(), target=manager):
        return read(target, signature, block, args, rpc=rpc)

    if oc.as_address(oc.words(view("POOL_MANAGER()"), 1)[0]) != POOL_MANAGER:
        raise ValueError("unexpected pool manager")
    count = oc.words(view("openPositionCount()"), 1)[0]
    if count > max_positions:
        raise ValueError("position enumeration limit exceeded")
    positions, salts, states = [], set(), {}
    for index in range(count):
        salt = oc.words(view("openSalts(uint256)", [index]), 1)[0]
        if salt in salts:
            raise ValueError("duplicate open salt")
        salts.add(salt)
        row = decode_position(view("positionOf(bytes32)", [salt]))
        pid = row["pool_id"]
        if pid not in states:
            # Uniswap v4 StateLibrary: pools mapping slot 6, packed slot0.
            # Same storage convention used by pool_choices.read_state in this project.
            slot = int(oc.digest(bytes.fromhex(pid[2:]) + (6).to_bytes(32, "big")), 16)
            word = oc.words(view("extsload(bytes32)", [slot], POOL_MANAGER), 1)[0]
            if not word % 2**160 or word >> 232 or word >> 208 != row["fee"]:
                raise ValueError("uninitialized or invalid pool state")
            tick = (word >> 160) % 2**24
            states[pid] = tick - 2**24 if tick >= 2**23 else tick
        positions.append(
            {
                "salt": "0x" + format(salt, "064x"),
                **row,
                **assess_position(row, states[pid]),
            }
        )
    if rpc("eth_getBlockByNumber", [block, False])["hash"] != head["hash"]:
        raise ValueError("snapshot block changed")
    return {
        "status": "complete",
        "read_only": True,
        "live_authorized": False,
        "chain_id": 8453,
        "block": int(block, 16),
        "block_hash": head["hash"],
        "source_commit": SOURCE_COMMIT,
        "source_urls": [
            SOURCE_ROOT + p
            for p in (
                "src/BaseLPManager.sol",
                "src/abstract/V4PositionManager.sol",
                "src/VolatileLPManager.sol",
                "deployments/8453.json",
            )
        ],
        "deployment_record_commit": "7898d9c1723aa524acb8f9f2a7183bc683812fe8",
        "open_position_count": count,
        "positions": positions,
        "can_withdraw": None,
        "limitations": [
            "Exact clone target is not factory-origin proof or deployed-source equivalence.",
            "Source reference commit differs from deployment record commit; no source audit.",
            "Spot tick geometry only; no token amounts, USD value, fees or exit simulation.",
            "Currency order is address order, not user buy/sell intent; no historic direction inferred.",
            "Permissions, oracle health and withdrawal ability are not assessed.",
        ],
    }


def narrow_signed(word, bits):
    value = oc.signed(word)
    if not -(2 ** (bits - 1)) <= value < 2 ** (bits - 1):
        raise ValueError("noncanonical signed ABI word")
    return value


def assess_position(position, tick):
    """Tick is log price currency1/currency0; intent and permissions are unknown.

    This is principal-side geometry, not amounts, fees, valuation or exit simulation.
    Tick alone cannot distinguish exact lower-boundary price from mixed principal.
    """
    if type(tick) is not int or not -887272 <= tick <= 887272:
        raise ValueError("invalid pool tick")
    if tick < position["tick_lower"]:
        status, side = "below_range", "currency0"
    elif tick >= position["tick_upper"]:
        status, side = "above_range", "currency1"
    else:
        status, side = "in_range", "both_or_boundary"
    return {
        "current_tick": tick,
        "range_status": status,
        "principal_side": side,
        "rising_tick_conversion": "currency0_to_currency1",
        "falling_tick_conversion": "currency1_to_currency0",
        "intent": "unknown",
        "can_withdraw": None,
    }


def decode_position(raw):
    """Decode the nine static ABI words, NOT the five StoredPosition fields."""
    words = oc.words(raw, 9)
    a, b, fee, spacing, hooks, lower, upper, liquidity, opened = words
    a, b, hooks = map(oc.as_address, (a, b, hooks))
    spacing = narrow_signed(spacing, 24)
    lower, upper = narrow_signed(lower, 24), narrow_signed(upper, 24)
    if not (
        int(a, 16) < int(b, 16)
        and hooks == oc.ZERO
        and 0 <= fee <= 1000000
        and 1 <= spacing <= 32767
        and -887272 <= lower < upper <= 887272
        and lower % spacing == upper % spacing == 0
        and 0 < liquidity < 2**128
        and 0 < opened < 2**64
    ):
        raise ValueError("invalid or absent hookless volatile position")
    return {
        "pool_id": "0x" + oc.digest(b"".join(n.to_bytes(32, "big") for n in words[:5])),
        "currency0": a,
        "currency1": b,
        "fee": fee,
        "tick_spacing": spacing,
        "hooks": hooks,
        "tick_lower": lower,
        "tick_upper": upper,
        "liquidity": str(liquidity),
        "opened_at": opened,
    }


def render_text(report):
    """Linear screen-reader-friendly report, no tables or color-only statuses."""
    if report["status"] != "complete":
        return (
            "Не удалось получить полный снимок позиций. Право вывести: не проверялось."
        )
    statuses = {
        "below_range": "ниже диапазона",
        "in_range": "в диапазоне",
        "above_range": "выше диапазона",
    }
    sides = {
        "currency0": "currency0",
        "currency1": "currency1",
        "both_or_boundary": "оба токена либо граница; точные количества не рассчитаны",
    }
    lines = [
        "UniSafe Volatile Base. Только чтение.",
        f"Блок: {report['block']}. Хеш: {report['block_hash']}.",
        f"Открытых позиций: {report['open_position_count']}.",
        "Право вывести: не проверялось. Разрешение на операции не предоставляется.",
    ]
    for i, row in enumerate(report["positions"], 1):
        lines.extend(
            [
                f"Позиция {i}. Salt: {row['salt']}.",
                f"Пул: {row['pool_id']}.",
                f"currency0: {row['currency0']}. currency1: {row['currency1']}.",
                "Нулевой адрес currency0 означает нативный ETH; тик относится к цене currency1/currency0.",
                f"Диапазон тиков: от {row['tick_lower']} включительно до {row['tick_upper']} исключительно.",
                f"Текущий тик: {row['current_tick']}. Статус: {statuses[row['range_status']]}.",
                f"Ликвидность: {row['liquidity']} (не количество токенов). Открыта: {row['opened_at']} Unix.",
                f"Основная ликвидность: {sides[row['principal_side']]}.",
                "При росте тика: currency0 → currency1. При снижении: currency1 → currency0.",
                "Это геометрия позиции, не история сделок и не намерение купить или продать.",
            ]
        )
    lines.extend(
        [
            "Комиссии, стоимость, исправность оракула и возможность выхода не оценивались.",
            "Совпадение цели клона не доказывает создание фабрикой или соответствие байткода исходникам.",
            f"Исходники ABI: {report['source_commit']}.",
            f"Коммит в deployment-записи отличается: {report['deployment_record_commit']}.",
            "Источники:",
            *report["source_urls"],
        ]
    )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manager", required=True, help="explicit public Base manager")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    try:
        report = collect(args.manager)
    except (ValueError, KeyError, TypeError, requests.RequestException):
        # Upstream errors can echo supplied identities; do not print raw exceptions.
        report = {
            "status": "error",
            "reason": "public_read_failed_or_invalid_input",
            "read_only": True,
            "live_authorized": False,
            "can_withdraw": None,
        }
    print(
        json.dumps(report, ensure_ascii=False, indent=2)
        if args.format == "json"
        else render_text(report)
    )
    return 0 if report["status"] == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
