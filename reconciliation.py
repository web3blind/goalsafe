"""Offline/injected-RPC Base receipt and accounting reconciliation. Never settles.

Bounded atomic swap + mint: verify_bounded (see its complete API docstring below).
Integration: verify(journal, *, digest, nonce, tx_hash, sender, manager, calldata,
expected_positions, expected_usdc_delta, rpc) -> JSON-compatible report or ValueError.
The caller supplies the approved digest (64 lowercase hex, limits.py format),
transaction hash, exact calldata and the COMPLETE expected post-position inventory
(salt, pool_id, tick_lower, tick_upper, liquidity). Empty means no open positions.
Digest is matched to the single pending limits reservation, NOT recomputed from
calldata: limits has no intent serialization. The caller must bind these approved
arguments to its digest upstream. Journal is opened mode=ro; limits.settle is never
called. A returned settlement dict is a candidate for separate journal integration,
not permission to execute. RPC is mandatory: importing/calling with synthetic
fixtures never needs network or credentials. All exceptions leave the journal alone.

Scope: ordinary zero-value type-2 EOA calls with an empty access list, post-Isthmus
Base (8453). Both safe receipt inclusion and block-hash stability are required;
safe is not finality and later reorgs require re-verification before settlement.
USDC delta is manager balanceOf at parent/end-of-receipt block, in raw 6-decimal
units. This is a BLOCK delta, not transaction attribution: other same-block
transactions may affect it, and inventory is end-of-block state. Equality checks
cannot establish sole causality. Archive reads may be required. RPC honesty,
deployed-source equivalence, withdrawal rights and execution approval are NOT proven.

Protocol fee evidence (public source retrieved 2026-12-16):
https://raw.githubusercontent.com/ethereum-optimism/op-geth/optimism/core/types/receipt.go
  Receipt gasUsed * effectiveGasPrice is the execution fee. l1Fee is already the
  complete L1 data fee (do not multiply by l1GasPrice or l1FeeScalar again).
  operatorFeeScalar and operatorFeeConstant are receipt fields, optional before
  Isthmus; there is NO standard aggregate operatorFee field in this source.
https://raw.githubusercontent.com/base/contracts/main/src/L2/GasPriceOracle.sol
  getOperatorFee(gasUsed): pre-Jovian floor(gasUsed*scalar/1e6)+constant;
  Jovian gasUsed*scalar*100+constant. isJovian() selects the fork at the receipt
  block. If both parameters are omitted, read both from L1Block at that block.
  Always check the computed fee against the oracle. Missing fields are NOT zero.
  A provider's optional operatorFee must agree. No estimates, maxFeePerGas,
  cumulativeGasUsed or fee scalars are substituted for actual expenditure.
https://docs.base.org/specifications/transactions/network-fees
  Execution, L1 security and operator fees are separate cost components.
Sources on moving branches are evidence references, not deployment attestations.
"""

import re
import sqlite3
from contextlib import closing
from copy import deepcopy
from pathlib import Path

import inventory
import limits

USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
GPO = "0x420000000000000000000000000000000000000f"
L1_BLOCK = "0x4200000000000000000000000000000000000015"


def quantity(value):
    """Strict unsigned JSON-RPC quantity; never accept booleans/decimal strings."""
    if not isinstance(value, str) or not re.fullmatch(
        r"0x(?:0|[1-9a-f][0-9a-f]*)", value
    ):
        raise ValueError("invalid RPC quantity")
    result = int(value, 16)
    if result >= 2**256:
        raise ValueError("RPC quantity overflow")
    return result


def hash32(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]{64}", value):
        raise ValueError("invalid lowercase bytes32")
    return value


def pending(path, digest, nonce):
    """Read the exact unresolved limits.py reservation without creating a database."""
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ValueError("invalid pending digest")
    if type(nonce) is not int or nonce < 0:
        raise ValueError("invalid nonce")
    uri = Path(path).absolute().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        rows = db.execute(
            "SELECT digest,nonce,created,ceiling,price FROM orders WHERE confirmed IS NULL"
        ).fetchall()
        spent = db.execute("SELECT coalesce(sum(paid),0) FROM orders").fetchone()[0]
    if len(rows) != 1 or rows[0][:2] != (digest, nonce):
        raise ValueError("pending digest or nonce mismatch")
    _, _, created, ceiling, price = rows[0]
    if any(type(n) is not int or n < 0 for n in (created, ceiling, price, spent)):
        raise ValueError("invalid journal accounting")
    return created, ceiling, price, spent


def view(rpc, target, signature, block, args=()):
    data = "0x" + inventory.oc.digest(signature.encode())[:8]
    data += "".join(format(n, "064x") for n in args)
    return inventory.oc.words(
        rpc("eth_call", [{"to": target, "data": data}, block]), 1
    )[0]


def actual_fees(receipt, block, *, rpc):
    """Strict post-Isthmus fee components, checked against receipt-block GPO."""
    gas = quantity(receipt["gasUsed"])
    price = quantity(receipt["effectiveGasPrice"])
    l1 = quantity(receipt["l1Fee"])
    if "operatorFeeScalar" not in receipt and "operatorFeeConstant" not in receipt:
        scalar = view(rpc, L1_BLOCK, "operatorFeeScalar()", block)
        constant = view(rpc, L1_BLOCK, "operatorFeeConstant()", block)
    else:
        scalar = quantity(receipt["operatorFeeScalar"])
        constant = quantity(receipt["operatorFeeConstant"])
    if gas == 0 or scalar >= 2**32 or constant >= 2**64:
        raise ValueError("invalid receipt fee fields")
    jovian = view(rpc, GPO, "isJovian()", block)
    if jovian not in (0, 1):
        raise ValueError("invalid fork flag")
    operator = (
        gas * scalar * 100 + constant if jovian else gas * scalar // 10**6 + constant
    )
    if operator != view(rpc, GPO, "getOperatorFee(uint256)", block, (gas,)):
        raise ValueError("operator receipt parameters disagree with oracle")
    if "operatorFee" in receipt and quantity(receipt["operatorFee"]) != operator:
        raise ValueError("provider operatorFee mismatch")
    return {
        "l2_fee_wei": str(gas * price),
        "l1_fee_wei": str(l1),
        "operator_fee_wei": str(operator),
        "paid_wei": str(gas * price + l1 + operator),
    }


def positions_match(expected, actual):
    """Complete salt set and exact pool/range/liquidity; no partial match."""

    def index(rows):
        result = {}
        for row in rows:
            salt, pool = hash32(row["salt"]), hash32(row["pool_id"])
            lo, hi = row["tick_lower"], row["tick_upper"]
            liq = row["liquidity"]
            if isinstance(liq, str) and re.fullmatch(r"[1-9][0-9]*", liq):
                liq = int(liq)
            if (
                salt in result
                or type(lo) is not int
                or type(hi) is not int
                or not -887272 <= lo < hi <= 887272
                or type(liq) is not int
                or not 0 < liq < 2**128
            ):
                raise ValueError("invalid or duplicate expected position")
            result[salt] = (pool, lo, hi, liq)
        return result

    if index(expected) != index(actual):
        raise ValueError("poststate positions mismatch")


def _verify(
    journal,
    *,
    digest,
    nonce,
    tx_hash,
    sender,
    manager,
    calldata,
    expected_positions,
    expected_usdc_delta,
    rpc,
    poststate_check=None,
):
    """Return verified/reverted accounting candidate; fail closed on missing evidence."""
    created, ceiling, price, spent = pending(journal, digest, nonce)
    tx_hash = hash32(tx_hash)
    sender, manager = inventory.oc.address(sender), inventory.oc.address(manager)
    if sender == inventory.oc.ZERO or manager in (
        inventory.oc.ZERO,
        inventory.IMPLEMENTATION,
    ):
        raise ValueError("explicit sender and manager clone required")
    if not isinstance(calldata, str) or not re.fullmatch(
        r"0x(?:[0-9a-f]{2}){4,}", calldata
    ):
        raise ValueError("invalid expected calldata")
    if type(expected_usdc_delta) is not int or not isinstance(expected_positions, list):
        raise ValueError("integer raw USDC delta and complete position list required")
    # Validate expectations before touching RPC, including duplicate salts.
    positions_match(expected_positions, expected_positions)
    if quantity(rpc("eth_chainId", [])) != 8453:
        raise ValueError("Base required")
    receipt = deepcopy(rpc("eth_getTransactionReceipt", [tx_hash]))
    if receipt is None:
        raise ValueError("receipt missing or pending")
    if not isinstance(receipt, dict):
        raise TypeError("invalid receipt")
    tx = rpc("eth_getTransactionByHash", [tx_hash])
    if tx is None:
        raise ValueError("transaction missing")
    if not isinstance(tx, dict):
        raise TypeError("invalid transaction")
    block = receipt["blockNumber"]
    height = quantity(block)
    block_hash = hash32(receipt["blockHash"])
    for key, wanted in (
        ("transactionHash", tx_hash),
        ("from", sender),
        ("to", manager),
        ("type", "0x2"),
    ):
        if receipt.get(key) != wanted:
            raise ValueError("receipt identity mismatch")
    for key, wanted in (
        ("hash", tx_hash),
        ("blockHash", block_hash),
        ("blockNumber", block),
        ("from", sender),
        ("to", manager),
        ("type", "0x2"),
        ("input", calldata),
        ("value", "0x0"),
        ("accessList", []),
    ):
        if tx.get(key) != wanted:
            raise ValueError("transaction identity mismatch")
    if (
        quantity(tx["nonce"]) != nonce
        or quantity(tx["chainId"]) != 8453
        or quantity(tx["transactionIndex"]) != quantity(receipt["transactionIndex"])
    ):
        raise ValueError("transaction nonce, chain or index mismatch")
    status = quantity(receipt["status"])
    if status not in (0, 1):
        raise ValueError("invalid receipt status")
    safe = rpc("eth_getBlockByNumber", ["safe", False])
    if height == 0 or height > quantity(safe["number"]):
        raise ValueError("receipt above safe head")

    def header(number, wanted_hash=None):
        row = rpc("eth_getBlockByNumber", [number, False])
        if quantity(row["number"]) != quantity(number):
            raise ValueError("wrong block number")
        hash32(row["hash"])
        if wanted_hash is not None and row["hash"] != wanted_hash:
            raise ValueError("reorg: block hash changed")
        return row

    head = header(block, block_hash)
    timestamp = quantity(head["timestamp"])
    if timestamp < created:
        raise ValueError("receipt predates reservation")
    parent_block = hex(height - 1)
    parent = header(parent_block, hash32(head["parentHash"]))
    fees = actual_fees(receipt, block, rpc=rpc)

    def pinned_rpc(method, params):
        # inventory.collect selects safe; bind its entire inventory to this receipt.
        if method == "eth_getBlockByNumber" and params == ["safe", False]:
            return head
        return rpc(method, params)

    snapshot = inventory.collect(manager, rpc=pinned_rpc)
    delta = view(rpc, USDC, "balanceOf(address)", block, (int(manager, 16),)) - view(
        rpc, USDC, "balanceOf(address)", parent_block, (int(manager, 16),)
    )
    if status:
        if poststate_check is not None:
            poststate_check(snapshot, delta, receipt, head, parent)
        else:
            positions_match(expected_positions, snapshot["positions"])
            if delta != expected_usdc_delta:
                raise ValueError("poststate USDC delta mismatch")
    # A revert consumes gas; it does not establish expected success poststate.
    header(parent_block, parent["hash"])
    header(block, block_hash)
    header(safe["number"], hash32(safe["hash"]))
    final_safe = rpc("eth_getBlockByNumber", ["safe", False])
    if quantity(final_safe["number"]) < height:
        raise ValueError("safe head regressed below receipt")
    if rpc("eth_getTransactionReceipt", [tx_hash]) != receipt:
        raise ValueError("receipt changed during verification")
    if pending(journal, digest, nonce) != (created, ceiling, price, spent):
        raise ValueError("journal changed during verification")
    paid = int(fees["paid_wei"])
    return {
        "status": "verified" if status else "reverted",
        "read_only": True,
        "live_authorized": False,
        "chain_id": 8453,
        "block": height,
        "block_hash": block_hash,
        "tx_hash": tx_hash,
        **fees,
        "inventory": snapshot,
        "usdc_delta": str(delta),
        "poststate_verified": bool(status),
        "within_reserved_fee": paid <= ceiling,
        "within_operation_limit": paid * price <= limits.CENT,
        "within_total_gas_budget": spent + paid <= limits.GAS,
        "settlement": {
            "digest": digest,
            "confirmed": timestamp,
            "paid": paid,
            "success": bool(status),
        },
    }


def verify(
    journal,
    *,
    digest,
    nonce,
    tx_hash,
    sender,
    manager,
    calldata,
    expected_positions,
    expected_usdc_delta,
    rpc,
):
    """Original exact-poststate API; legacy upstream digest binding is unchanged."""
    return _verify(
        journal,
        digest=digest,
        nonce=nonce,
        tx_hash=tx_hash,
        sender=sender,
        manager=manager,
        calldata=calldata,
        expected_positions=expected_positions,
        expected_usdc_delta=expected_usdc_delta,
        rpc=rpc,
    )


ALLOCATE = "allocate((bytes32,bytes32,int24,int24,bool,uint256,uint160,uint256,uint256,uint256,uint128)[])"
LEG_FIELDS = (
    "pool_id",
    "salt",
    "tick_lower",
    "tick_upper",
    "zero_for_one",
    "swap_amount_in",
    "swap_price_limit",
    "min_amount_out",
    "amount0_desired",
    "amount1_desired",
    "min_liquidity",
)
CORE_ASSETS = {
    inventory.oc.ZERO,
    "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf",
    "0xfde4c96c8593536e31f229ea8f37b2ada2699bb2",
}
POSITION_FIELDS = (
    "salt",
    "pool_id",
    "currency0",
    "currency1",
    "fee",
    "tick_spacing",
    "hooks",
    "tick_lower",
    "tick_upper",
    "opened_at",
)


def _interval(value, *, low, high):
    if (
        not isinstance(value, (tuple, list))
        or len(value) != 2
        or any(type(n) is not int for n in value)
        or not low <= value[0] <= value[1] <= high
    ):
        raise ValueError("invalid independent bounds")
    return tuple(value)


def _approved_allocate(calldata, leg, position):
    """Canonical single-leg ABI from independent intent, not from observed input."""
    if not isinstance(leg, dict) or set(leg) != set(LEG_FIELDS):
        raise ValueError("complete approved allocate leg required")
    for key in ("pool_id", "salt"):
        hash32(leg[key])
    for key in ("tick_lower", "tick_upper"):
        if type(leg[key]) is not int:
            raise ValueError("integer approved ticks required")
    if not -887272 <= leg["tick_lower"] < leg["tick_upper"] <= 887272:
        raise ValueError("invalid approved range")
    if type(leg["zero_for_one"]) is not bool:
        raise ValueError("approved swap direction required")
    for key, bits in (
        ("swap_amount_in", 255),
        ("swap_price_limit", 160),
        ("min_amount_out", 128),
        ("amount0_desired", 128),
        ("amount1_desired", 128),
        ("min_liquidity", 128),
    ):
        n = leg[key]
        if type(n) is not int or not 0 < n < 2**bits:
            raise ValueError("positive bounded approved swap/mint fields required")
    if not isinstance(position, dict) or set(position) != {
        "pool_id",
        "salt",
        "tick_lower",
        "tick_upper",
        "liquidity_min",
        "liquidity_max",
    }:
        raise ValueError("exact expected position bounds required")
    for key in ("pool_id", "salt", "tick_lower", "tick_upper"):
        if position[key] != leg[key]:
            raise ValueError("approved leg and position disagree")
    bounds = _interval(
        (position["liquidity_min"], position["liquidity_max"]), low=1, high=2**128 - 1
    )
    if bounds[0] < leg["min_liquidity"]:
        raise ValueError("liquidity floor weaker than signed minimum")
    words = [32, 1]
    for key in LEG_FIELDS:
        value = leg[key]
        words.append(int(value, 16) if isinstance(value, str) else int(value))
    wanted = "0x" + inventory.oc.digest(ALLOCATE.encode())[:8]
    wanted += "".join(format(n % 2**256, "064x") for n in words)
    if calldata != wanted:
        raise ValueError("signed calldata semantics mismatch")
    return bounds


def _unchanged_positions(expected, actual):
    positions_match(expected, actual)
    by_salt = {row["salt"]: row for row in actual}
    for row in expected:
        if any(row[key] != by_salt[row["salt"]][key] for key in POSITION_FIELDS):
            raise ValueError("prior position metadata changed")


def _attributed_events(receipt, manager, leg, liquidity, usdc_delta):
    """Require tx-scoped v4 swap/mint, manager allocation, and USDC transfer net.

    IPoolManager event ABI: Uniswap/v4-core src/interfaces/IPoolManager.sol.
    Allocated ABI: BaseLPManager.sol at inventory.SOURCE_COMMIT.
    Event attribution is evidence under RPC/source assumptions, not trace proof.
    """
    signatures = {
        "mint": "ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)",
        "swap": "Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)",
        "allocate": "Allocated(uint256)",
        "transfer": "Transfer(address,address,uint256)",
    }
    topics = {k: "0x" + inventory.oc.digest(v.encode()) for k, v in signatures.items()}
    found = {"mint": [], "swap": [], "allocate": []}
    net, indices = 0, set()
    event_indices = {}
    logs = receipt["logs"]
    if not isinstance(logs, list):
        raise TypeError("receipt logs required")
    sender_topic = "0x" + format(int(manager, 16), "064x")
    for log in logs:
        if log.get("removed") is not False or any(
            log.get(k) != receipt[k]
            for k in ("transactionHash", "blockHash", "blockNumber", "transactionIndex")
        ):
            raise ValueError("event attribution identity mismatch")
        index = quantity(log["logIndex"])
        if index in indices:
            raise ValueError("duplicate event log index")
        indices.add(index)
        ts = log["topics"]
        if not isinstance(ts, list) or not ts:
            raise ValueError("invalid event topics")
        for topic in ts:
            hash32(topic)
        if log["address"] == inventory.POOL_MANAGER and ts[0] in (
            topics["mint"],
            topics["swap"],
        ):
            if len(ts) != 3:
                raise ValueError("invalid pool event topics")
            if ts[2] == sender_topic:
                if ts[1] != leg["pool_id"]:
                    raise ValueError("unexpected pool event")
                kind = "mint" if ts[0] == topics["mint"] else "swap"
                event_indices[kind] = index
                found[kind].append(
                    inventory.oc.words(log["data"], 4 if kind == "mint" else 6)
                )
        if log["address"] == manager and ts[0] == topics["allocate"]:
            if len(ts) != 1:
                raise ValueError("invalid allocation event")
            event_indices["allocate"] = index
            found["allocate"].append(inventory.oc.words(log["data"], 1))
        if log["address"] == USDC and ts[0] == topics["transfer"]:
            if len(ts) != 3:
                raise ValueError("invalid transfer event")
            amount = inventory.oc.words(log["data"], 1)[0]
            # Both addresses must be canonical ABI words.
            inventory.oc.as_address(int(ts[1], 16))
            inventory.oc.as_address(int(ts[2], 16))
            net += amount * ((ts[2] == sender_topic) - (ts[1] == sender_topic))
    if any(len(found[k]) != 1 for k in found):
        raise ValueError("exactly one attributed swap, mint and allocation required")
    if not event_indices["swap"] < event_indices["mint"] < event_indices["allocate"]:
        raise ValueError("atomic swap/mint event order mismatch")
    mint, swap = found["mint"][0], found["swap"][0]
    if (
        inventory.narrow_signed(mint[0], 24) != leg["tick_lower"]
        or inventory.narrow_signed(mint[1], 24) != leg["tick_upper"]
        or inventory.oc.signed(mint[2]) != liquidity
        or mint[3] != int(leg["salt"], 16)
        or found["allocate"][0] != [1]
    ):
        raise ValueError("attributed mint mismatch")
    a0, a1 = (inventory.narrow_signed(n, 128) for n in swap[:2])
    spent, received = (-a0, a1) if leg["zero_for_one"] else (-a1, a0)
    if spent != leg["swap_amount_in"] or received < leg["min_amount_out"]:
        raise ValueError("attributed swap amounts mismatch")
    if net != usdc_delta:
        raise ValueError("transaction USDC transfers disagree with block delta")


def verify_bounded(
    journal,
    *,
    digest,
    nonce,
    tx_hash,
    sender,
    manager,
    calldata,
    approved_leg,
    prior_positions,
    expected_position,
    expected_usdc_delta,
    expected_asset_balances,
    rpc,
):
    """Offline/injected Base atomic swap + NEW mint verification; never settles.

    digest MUST be tx_hash[2:] (dispatch.once's keccak of validated signed bytes).
    calldata and approved_leg are independently approved BEFORE execution. The leg
    has exactly LEG_FIELDS, typed as bytes32 strings, int ticks/amounts, bool
    zero_for_one. Only one positive exact-input swap and two-sided mint supported.
    expected_position has pool_id/salt/ticks and inclusive int liquidity_min/max.
    prior_positions is the COMPLETE independently recorded pre-inventory, including
    POSITION_FIELDS and liquidity. It is checked against parent AND post inventories.
    expected_usdc_delta is an inclusive signed raw-unit (min,max) interval.
    expected_asset_balances maps lowercase currency addresses to inclusive unsigned
    POST-balance (min,max) intervals; native ETH uses ZERO. ETH, cbBTC, USDT and all
    position currencies other than USDC MUST be covered. Supply any other assets
    whose custody is in scope too. Arbitrary unknown ERC20s cannot be enumerated.

    Reuses verify's safe/reorg/journal checks and complete Base actual fees. Extra
    reads run INSIDE its stability fence. Receipt events independently attribute
    swap/mint and USDC net; inventory/balances remain end-of-block, not trace state.
    Same-block interference can fail closed; matching bounds do not prove causality
    for other assets. A revert returns fees with poststate/event verification false.
    RPC honesty and prior approval provenance remain caller responsibilities. No
    cryptographic signature recovery here: upstream signer validation is required.
    """
    approved_leg = deepcopy(approved_leg)
    prior_positions = deepcopy(prior_positions)
    expected_position = deepcopy(expected_position)
    expected_asset_balances = deepcopy(expected_asset_balances)
    if digest != hash32(tx_hash)[2:]:
        raise ValueError("digest must bind signed transaction hash")
    manager = inventory.oc.address(manager)
    if not isinstance(prior_positions, list):
        raise TypeError("complete prior position list required")
    positions_match(prior_positions, prior_positions)
    bounds = _approved_allocate(calldata, approved_leg, expected_position)
    delta_bounds = _interval(expected_usdc_delta, low=-(2**256 - 1), high=2**256 - 1)
    if not isinstance(expected_asset_balances, dict):
        raise TypeError("independent asset post-balance bounds required")
    assets = {}
    for asset, interval in expected_asset_balances.items():
        if inventory.oc.address(asset) != asset or asset == USDC:
            raise ValueError("canonical non-USDC asset required")
        assets[asset] = _interval(interval, low=0, high=2**256 - 1)
    if not CORE_ASSETS <= assets.keys():
        raise ValueError("complete core asset bounds required")
    for row in prior_positions:
        for field in POSITION_FIELDS:
            if field not in row:
                raise ValueError("complete prior position metadata required")
        if row["salt"] == expected_position["salt"]:
            raise ValueError("new position salt collides with prior inventory")
    checked_balances = {}

    def check(snapshot, delta, receipt, head, parent):
        def parent_rpc(method, params):
            if method == "eth_getBlockByNumber" and params == ["safe", False]:
                return parent
            return rpc(method, params)

        prior = inventory.collect(manager, rpc=parent_rpc)["positions"]
        _unchanged_positions(prior_positions, prior)
        current = snapshot["positions"]
        new = [r for r in current if r["salt"] == expected_position["salt"]]
        old = [r for r in current if r["salt"] != expected_position["salt"]]
        _unchanged_positions(prior_positions, old)
        if len(new) != 1:
            raise ValueError("exactly one expected new position required")
        row = new[0]
        if row["opened_at"] != quantity(head["timestamp"]):
            raise ValueError("new position opened outside receipt timestamp")
        for key in ("pool_id", "salt", "tick_lower", "tick_upper"):
            if row[key] != expected_position[key]:
                raise ValueError("new position identity mismatch")
        liquidity = int(row["liquidity"])
        if not bounds[0] <= liquidity <= bounds[1]:
            raise ValueError("liquidity outside prior bounds")
        if not delta_bounds[0] <= delta <= delta_bounds[1]:
            raise ValueError("USDC delta outside prior bounds")
        required = {r[k] for r in current for k in ("currency0", "currency1")} - {USDC}
        if not required <= assets.keys():
            raise ValueError("position currency missing independent balance bounds")
        for asset, (lo, hi) in assets.items():
            balance = (
                quantity(rpc("eth_getBalance", [manager, head["number"]]))
                if asset == inventory.oc.ZERO
                else view(
                    rpc,
                    asset,
                    "balanceOf(address)",
                    head["number"],
                    (int(manager, 16),),
                )
            )
            if not lo <= balance <= hi:
                raise ValueError("asset post-balance outside prior bounds")
            checked_balances[asset] = str(balance)
        _attributed_events(receipt, manager, approved_leg, liquidity, delta)

    result = _verify(
        journal,
        digest=digest,
        nonce=nonce,
        tx_hash=tx_hash,
        sender=sender,
        manager=manager,
        calldata=calldata,
        expected_positions=prior_positions,
        expected_usdc_delta=delta_bounds[0],
        rpc=rpc,
        poststate_check=check,
    )
    result["event_attribution_verified"] = result["poststate_verified"]
    result["asset_post_balances"] = checked_balances
    return result
