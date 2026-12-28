"""Local-only UniSafe Volatile maintenance plans; no transport, wallet or CLI.

ABI source: https://github.com/dao-envelop/uni-smart-wallet/blob/
7898d9c1723aa524acb8f9f2a7183bc683812fe8/src/VolatileLPManager.sol
Supports claimFees, legacy no-swap recenter and unsigned same-pool/salt full-burn
moveLiquidity with one token-capped leg. The controller fences capped execution.
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Context:
    manager: str
    caller: str
    implementation: str
    chain_id: int
    block_number: int
    block_hash: str


@dataclass(frozen=True)
class Position:
    currency0: str
    currency1: str
    fee: int
    tick_spacing: int
    hooks: str
    tick_lower: int
    tick_upper: int
    liquidity: int
    opened_at: int


@dataclass(frozen=True)
class Plan:
    context: Context
    position: Position
    salt: str
    operation: str
    params: tuple = ()


def _hex(value, size):
    if not isinstance(value, str) or not re.fullmatch(
        r"0x[0-9a-fA-F]{" + str(size * 2) + "}", value
    ):
        raise ValueError("invalid fixed-width hex")
    return value.lower()


def _uint(n, bits, minimum=0):
    if type(n) is not int or not minimum <= n < 2**bits:
        raise ValueError("invalid unsigned integer")


def _range(lower, upper, spacing):
    if (
        type(lower) is not int
        or type(upper) is not int
        or not -887272 <= lower < upper <= 887272
        or lower % spacing
        or upper % spacing
    ):
        raise ValueError("invalid tick range")


def _validate(plan):
    c, p = plan.context, plan.position
    for a in (c.manager, c.caller, c.implementation):
        if int(_hex(a, 20), 16) == 0:
            raise ValueError("zero account")
    if c.manager.lower() == c.implementation.lower():
        raise ValueError("implementation is not a manager")
    _uint(c.chain_id, 64, 1)
    if c.chain_id != 8453:
        raise ValueError("only Base is supported")
    _uint(c.block_number, 64, 1)
    if int(_hex(c.block_hash, 32), 16) == 0:
        raise ValueError("zero block hash")
    _hex(plan.salt, 32)  # Zero salt is valid Solidity bytes32, not an absent position.
    a, b = int(_hex(p.currency0, 20), 16), int(_hex(p.currency1, 20), 16)
    if a >= b or int(_hex(p.hooks, 20), 16) != 0:
        raise ValueError("only sorted hookless pools")
    _uint(p.fee, 24)
    if p.fee > 1_000_000:
        raise ValueError("dynamic or invalid fee")
    _uint(p.tick_spacing, 15, 1)
    _range(p.tick_lower, p.tick_upper, p.tick_spacing)
    _uint(p.liquidity, 128, 1)
    _uint(p.opened_at, 64, 1)
    if plan.operation == "claimFees":
        if plan.params:
            raise ValueError("claim has no additional parameters")
    elif plan.operation == "recenter":
        if len(plan.params) not in (7, 9):
            raise ValueError("invalid recenter tuple")
        lower, upper, direction, amount, limit, min_out, *_, min_liquidity = plan.params
        _range(lower, upper, p.tick_spacing)
        if (lower, upper) == (p.tick_lower, p.tick_upper):
            raise ValueError("recenter must change the range")
        if type(direction) is not bool:
            raise ValueError("direction must be boolean")
        _uint(amount, 256)
        _uint(limit, 160)
        _uint(min_out, 256)
        if len(plan.params) == 9:
            import valuation

            for cap in plan.params[6:8]:
                _uint(cap, 128, 1)

            usdc = valuation.TOKENS["USDC"]
            if ((p.currency0, p.currency1) not in (
                (valuation.TOKENS["ETH"], usdc),
                (usdc, valuation.TOKENS["cbBTC"]),
            ) or direction != (p.currency0 == usdc)
                    or not 0 < amount <= 25_000_000 or not limit or not min_out):
                raise ValueError("only bounded USDC-funded recenter swaps")
        elif amount or limit or min_out:
            raise ValueError("noncanonical no-swap recenter")
        _uint(min_liquidity, 128, 1)
    else:
        raise ValueError("unsupported maintenance operation")


def build_claim_fees(context, position, *, salt):
    plan = Plan(context, position, salt, "claimFees")
    _validate(plan)
    return plan


def build_recenter(
    context,
    position,
    *,
    salt,
    new_tick_lower,
    new_tick_upper,
    zero_for_one,
    swap_amount_in,
    swap_price_limit,
    min_amount_out,
    min_liquidity,
):
    """Legacy no-swap RECENTER; token-capped swaps use capped_recenter.build."""
    plan = Plan(
        context,
        position,
        salt,
        "recenter",
        (
            new_tick_lower,
            new_tick_upper,
            zero_for_one,
            swap_amount_in,
            swap_price_limit,
            min_amount_out,
            min_liquidity,
        ),
    )
    _validate(plan)
    return plan


def _word(n):
    return format(n % 2**256, "064x")


def build_call(plan):
    """Return an eth_call object, not authorization to broadcast it."""
    _validate(plan)
    if len(plan.params) == 9:
        import capped_recenter

        return capped_recenter.call(plan)
    selector = "4effae80" if plan.operation == "claimFees" else "1bb7c460"
    data = selector + _hex(plan.salt, 32)[2:]
    data += "".join(_word(int(n)) for n in plan.params)
    return {
        "from": _hex(plan.context.caller, 20),
        "to": _hex(plan.context.manager, 20),
        "value": "0x0",
        "gas": hex(5_000_000),
        "data": "0x" + data,
    }


def _position_words(p):
    return (
        int(p.currency0, 16),
        int(p.currency1, 16),
        p.fee,
        p.tick_spacing,
        int(p.hooks, 16),
        p.tick_lower,
        p.tick_upper,
        p.liquidity,
        p.opened_at,
    )


def simulate(plan, *, rpc):
    """Simulate one operation using injected rpc(method, params) -> decoded result.

    No default transport or account discovery. Reverts/transport errors and every
    guard failure raise ValueError; provider exception text is never propagated.
    Caller must independently authenticate the expected implementation deployment.
    EIP-1898 support is required: no fallback to latest or state overrides.
    Success is not a quote, post-state proof, or permission to broadcast.
    """
    call = build_call(plan)  # Revalidate even manually constructed/modified plans.
    c, p = plan.context, plan.position
    block = {"blockHash": _hex(c.block_hash, 32), "requireCanonical": True}

    def request(method, params):
        try:
            return rpc(method, params)
        except (ValueError, RuntimeError, OSError):
            raise ValueError(
                "RPC failed or operation reverted (details redacted)"
            ) from None

    def check_head():
        head = request("eth_getBlockByNumber", [hex(c.block_number), False])
        if (
            not isinstance(head, dict)
            or head.get("number") != hex(c.block_number)
            or _hex(head.get("hash"), 32) != block["blockHash"]
        ):
            raise ValueError("snapshot block mismatch")

    def view(selector, args, count):
        data = "0x" + selector + "".join(_word(n) for n in args)
        raw = request("eth_call", [{"to": call["to"], "data": data}, block.copy()])
        raw = _hex(raw, 32 * count)
        return [int(raw[2 + i * 64 : 66 + i * 64], 16) for i in range(count)]

    if request("eth_chainId", []) != hex(c.chain_id):
        raise ValueError("RPC chain mismatch")
    check_head()
    clone = (
        "0x363d3d373d3d3d363d73"
        + _hex(c.implementation, 20)[2:]
        + "5af43d82803e903d91602b57fd5bf3"
    )
    code = request("eth_getCode", [call["to"], block.copy()])
    if not isinstance(code, str) or code.lower() != clone:
        raise ValueError("not an exact expected EIP-1167 manager")
    code = request("eth_getCode", [_hex(c.implementation, 20), block.copy()])
    if not isinstance(code, str) or not re.fullmatch(r"0x(?:[0-9a-fA-F]{2})+", code):
        raise ValueError("implementation has no valid bytecode")
    if view("2c5426f3", (), 1) != [3001]:
        raise ValueError("not Volatile product type 3001")
    owner = view("6352211e", (1,), 1)[0]
    _uint(owner, 160, 1)
    if owner != int(c.caller, 16) and view("13e7c9d8", (int(c.caller, 16),), 1) != [1]:
        raise ValueError("caller is neither owner nor authorized operator")
    actual = view("9fedf616", (int(plan.salt, 16),), 9)
    if actual != [n % 2**256 for n in _position_words(p)]:
        raise ValueError("open position differs from explicit expected snapshot")
    if request("eth_call", [call, block.copy()]) != "0x":
        raise ValueError("unexpected nonempty maintenance return data")
    check_head()
    return {
        "status": "simulation_pass",
        "operation": plan.operation,
        "chain_id": c.chain_id,
        "block_number": c.block_number,
        "block_hash": block["blockHash"],
        "read_only": True,
        "live_authorized": False,
        "limitations": [
            "Expected implementation identity is caller-supplied, not deployment proof.",
            "Owner bypasses operator oracle guards; this is not an independent price check.",
            "No fee quote, new-liquidity amount, logs, or post-state from eth_call.",
            "Only this pinned block and isolated call; no execution or future-state guarantee.",
        ],
    }
