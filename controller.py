"""Explicit, opt-in Base 8453 OPEN integration. No CLI/default key/transport.

run(db, manager, operator, *, risk_check, sign, post, rpc, clock) -> dict:
  db: existing limits.initialize(Path) journal on a local filesystem supporting
      flock and SQLite FULL durability. Keep this journal across EVERY restart.
  manager/operator: independently authenticated public addresses, not discovery.
  clock() -> integer Unix seconds; timestamps outside mandate validity fail closed.
  rpc(method, params): injected read-only JSON-RPC result (no JSON envelope).
  risk_check(candidate, *, manager, operator, now) -> independent mandate dict:
      chain_id=8453, action='OPEN', manager/operator, block_hash (candidate safe
      hash), checked_at/expires_at (<=60s lifetime), complete=True, critical=False,
      approved_leg (reconciliation.LEG_FIELDS), prior_positions=[] (OPEN only),
      expected_position (bounded liquidity), expected_usdc_delta [min,max],
      expected_asset_balances (canonical asset -> [min,max]), reserve_usdc decimal.
      This TRUSTED callback must authenticate complete external risk sources and
      independently approve semantics/bounds, NOT simply echo a planner result.
      Bounds and leg are checked against planner AND current on-chain state.
  sign(transaction, *, approved_transaction, expected_sender, manager,
       operation='allocate') -> signer result. Use verified_signer(key_fd,
       passphrase_fd) to bind explicitly supplied encrypted-PKCS8/EOF descriptors.
      No descriptor/key discovery. Raw output is independently verified again.
  post(raw_bytes) -> exact '0x'+keccak hash, ONE invocation only, no retries.
      Must not retry internally. A timeout/wrong reply is pending, never replayed.

Statuses: HOLD (no dispatch, including durable positive final-gate refusals),
REVIEW (manual intervention), BUSY, PENDING, SETTLED, REVERTED. Reasons are redacted;
raw envelopes never returned or persisted. An intent is durable BEFORE invoking
sign; digest is durable BEFORE reserve/post. Crash at an ambiguous signing/
pre-reserve boundary blocks for manual review; recovery NEVER changes signed
into an unposted terminal. reviewed_unposted is a separately reviewed manual
marker. Only synchronous known fee/FX drift or expiry before dispatch may record
rejected_unposted. Both retain the original attempt timestamp and cooldown.
Reserved intents restart in read-only reconciliation only.
Read-only LP observations after stopped admission/successful recovery are not
servicing authorization. Optional service_check and service_evidence connect
CLAIM/no-swap RECENTER under the same lock, signature policy and order journal.
They require independently trusted current economics/stateful simulation, never
history alone. No withdrawal, default key or broadcast transport is supplied.
Caller owns callback trust, RPC honesty, FD lifecycle and durable journal backups;
flock coordinates this controller, not unrelated tools using the same account.

Capped moveLiquidity requires an exact bounded_move_v1 policy produced by
independent mandate/capital/fee revalidation, before intent and key access and
again before the sole dispatch. Boolean/callback capabilities grant nothing.
All operations use unconditional production signed-byte verification; recovery
uses only public transaction/receipt/state evidence and never signs or resends.
Existing ambiguous intents still require manual review; none are cleared.
"""

import fcntl
import json
import os
import re
import sqlite3
import time
from contextlib import closing
from copy import deepcopy
from decimal import Decimal
from pathlib import Path
from types import FunctionType, SimpleNamespace

import dispatch
import entry
import fee_budget
import inventory
import limits
import oracle_check as oc
import reconciliation
import service_history
import shadow
import signer
import valuation

# Only fixed labels may leave the controller. Never log upstream payloads.
CHECK_FAILURES = {
    "claim proceeds left original floors": "claim_floor",
    "service outcome left original bounds": "state_changed",
    "service cost evidence worsened": "cost_changed",
    "service evidence expired": "expired",
    "risk evidence incomplete or expired": "expired",
    "service evidence identity incomplete": "evidence",
    "service economic or cumulative cost exceeded": "cost_limit",
    "stale latest block": "head",
    "canonical block changed": "reorg",
    "service snapshot reorg": "reorg",
    "pending/latest nonce mismatch": "nonce",
    "uneconomic claim": "claim_cost",
    "simulation net fees too low": "claim_floor",
    "principal budget exhausted": "capital",
    "portfolio risk veto": "risk",
}
READ_ERRORS = (
    ValueError,
    KeyError,
    TypeError,
    OSError,
    RuntimeError,
    ArithmeticError,
    sqlite3.Error,
    StopIteration,
)

READS = frozenset(
    {
        "eth_chainId",
        "eth_getBlockByNumber",
        "eth_getCode",
        "eth_getBalance",
        "eth_call",
        "eth_getLogs",
        "eth_estimateGas",
        "eth_maxPriorityFeePerGas",
        "eth_getTransactionCount",
        "eth_getTransactionReceipt",
        "eth_getTransactionByHash",
    }
)


class _GateRefusal(ValueError):
    """Positive local predicate failure, never an upstream diagnostic."""


REFUSAL_REASONS = frozenset(
    {"final_fee_drift", "final_risk_expired", "final_snapshot_expired"}
)


def verified_signer(key_fd, passphrase_fd):
    """One-use explicit FD adapter; caller retains ownership of both descriptors."""
    used = False

    def sign(transaction, **policy):
        nonlocal used
        signer.validate_signing_policy(transaction, **policy)
        if used:
            raise ValueError("FD adapter already consumed")
        used = True
        return signer.sign_transaction(
            transaction, key_fd=key_fd, passphrase_fd=passphrase_fd, **policy
        )

    return sign


def _planner(rpc):
    # entry has an older module-global transport API. Rebind its own functions in
    # an isolated namespace rather than mutating global RPC (including threads).
    namespace = vars(entry).copy()
    namespace["rpc"] = rpc
    for name, value in vars(entry).items():
        if isinstance(value, FunctionType) and value.__module__ == entry.__name__:
            if name == "rpc":
                continue
            fn = FunctionType(
                value.__code__, namespace, name, value.__defaults__, value.__closure__
            )
            fn.__kwdefaults__ = value.__kwdefaults__
            namespace[name] = fn
    return SimpleNamespace(**namespace)


def _time(clock):
    try:
        now = clock()
    except _GateRefusal:
        raise ValueError("unverified clock failure") from None
    if type(now) is not int or now < 0:
        raise ValueError("integer clock required")
    return now


def _fresh(mandate, now):
    a, b = mandate["checked_at"], mandate["expires_at"]
    if (
        type(a) is not int
        or type(b) is not int
        or now < a
        or not 0 < b - a <= 60
        or mandate["complete"] is not True
        or mandate["critical"] is not False
    ):
        raise ValueError("risk evidence incomplete or expired")
    if now > b:
        raise _GateRefusal("final_risk_expired")


def _schema(db, manager, operator):
    with db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS controller_identity "
            "(singleton INTEGER PRIMARY KEY CHECK(singleton=1), manager TEXT, operator TEXT) STRICT"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS controller_intents "
            "(id INTEGER PRIMARY KEY, created INTEGER, payload TEXT, stage TEXT, digest TEXT UNIQUE) STRICT"
        )
        db.execute(
            "INSERT OR IGNORE INTO controller_identity VALUES(1,?,?)",
            (manager, operator),
        )
        if db.execute(
            "SELECT manager,operator FROM controller_identity"
        ).fetchall() != [(manager, operator)]:
            raise ValueError("journal identity mismatch")


def _write(db, ident, stage, digest=None):
    with db:
        db.execute(
            "UPDATE controller_intents SET stage=?,digest=coalesce(?,digest) WHERE id=?",
            (stage, digest, ident),
        )


def _unposted(db, row, manager, operator):
    """Recognize a separately reviewed terminal marker, never manufacture one.

    This checks journal consistency, not absence of a signature outside this
    process. The operator owns that manual evidence and the original journal.
    """
    _, created, payload, stage, digest = row
    if (
        type(created) is not int
        or created < 0
        or not isinstance(digest, str)
        or re.fullmatch(r"[a-f0-9]{64}", digest) is None
        or db.execute("SELECT 1 FROM orders WHERE digest=?", (digest,)).fetchone()
    ):
        raise ValueError("invalid unposted journal")
    intent = json.loads(payload)
    expected = {"mandate", "transaction"}
    if stage == "rejected_unposted":
        expected.add("rejection_reason")
    if not isinstance(intent, dict) or set(intent) != expected:
        raise ValueError("invalid unposted payload")
    if (
        stage == "rejected_unposted"
        and intent["rejection_reason"] not in REFUSAL_REASONS
    ):
        raise ValueError("unknown refusal reason")
    m, tx = intent["mandate"], intent["transaction"]
    if not isinstance(m, dict) or set(m) != {
        "chain_id",
        "manager",
        "operator",
        "action",
        "block_hash",
        "checked_at",
        "expires_at",
        "complete",
        "critical",
        "approved_leg",
        "expected_position",
        "prior_positions",
        "expected_usdc_delta",
        "expected_asset_balances",
        "reserve_usdc",
    }:
        raise ValueError("invalid unposted mandate fields")
    if (
        not isinstance(tx, dict)
        or set(tx)
        != {
            "type",
            "chainId",
            "nonce",
            "gasLimit",
            "maxFeePerGas",
            "maxPriorityFeePerGas",
            "to",
            "value",
            "data",
            "accessList",
        }
        or any(
            type(tx[k]) is not int or tx[k] < 0
            for k in (
                "type",
                "chainId",
                "nonce",
                "gasLimit",
                "maxFeePerGas",
                "maxPriorityFeePerGas",
                "value",
            )
        )
    ):
        raise ValueError("invalid unposted transaction fields")
    if (
        tx["gasLimit"] < 21000
        or not 0 <= tx["maxPriorityFeePerGas"] <= tx["maxFeePerGas"]
        or tx["maxFeePerGas"] == 0
    ):
        raise ValueError("invalid unposted gas policy")
    if (
        m.get("action") != "OPEN"
        or m.get("chain_id") != 8453
        or m.get("manager") != manager
        or m.get("operator") != operator
        or tx.get("to") != manager
        or tx.get("chainId") != 8453
        or tx.get("type") != 2
        or tx.get("value") != 0
        or tx.get("accessList") != []
        or type(tx.get("nonce")) is not int
        or tx["nonce"] < 0
        or tx["nonce"] > db.execute("SELECT count(*) FROM orders").fetchone()[0]
        or stage not in {"reviewed_unposted", "rejected_unposted"}
    ):
        raise ValueError("unposted identity or stage mismatch")
    _fresh(m, created)
    reconciliation._approved_allocate(
        tx["data"], m["approved_leg"], m["expected_position"]
    )


def _reject_unposted(db, ident, payload, digest, reason, manager, operator):
    """Only called synchronously after signed commit and before dispatch entry."""
    if reason not in REFUSAL_REASONS:
        raise ValueError("unknown final refusal")
    intent = json.loads(payload)
    intent["rejection_reason"] = reason
    rejected = json.dumps(intent, sort_keys=True, allow_nan=False)
    with db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT * FROM controller_intents WHERE id=?", (ident,)
        ).fetchone()
        if row is None or row[2:] != (payload, "signed", digest):
            raise ValueError("signed journal changed")
        if db.execute(
            "SELECT 1 FROM orders WHERE nonce=?", (intent["transaction"]["nonce"],)
        ).fetchone():
            raise ValueError("nonce already reserved")
        _unposted(
            db,
            (ident, row[1], rejected, "rejected_unposted", digest),
            manager,
            operator,
        )
        if (
            db.execute(
                "UPDATE controller_intents SET stage='rejected_unposted',payload=? "
                "WHERE id=? AND stage='signed' AND digest=? AND payload=?",
                (rejected, ident, digest, payload),
            ).rowcount
            != 1
        ):
            raise ValueError("unposted commit failed")
    return {"status": "HOLD", "reason": reason}


def _recover(path, db, row, manager, operator, rpc):
    ident, _, payload, _stage, digest = row
    result = {"status": "REVIEW", "reason": "ambiguous_signing_intent"}
    if _stage == 'capital_review':
        return {'status':'REVIEW','reason':'capital_return_price_unverified','tx_hash':'0x'+digest}
    if _stage not in {"signing", "signed", "reserved", "fee_review"}:
        return result
    if digest is None:
        return result
    result["tx_hash"] = "0x" + digest
    order = db.execute(
        "SELECT confirmed,success,paid,ceiling,price,(SELECT sum(paid) FROM orders) FROM orders WHERE digest=?",
        (digest,),
    ).fetchone()
    if order is None:
        return result  # Signed but not reserved: NEVER try to sign/reserve/post it.
    if order[0] is not None:
        paid, ceiling, price, total = order[2:]
        if (
            _stage == "fee_review"
            or paid > ceiling
            or paid * price > limits.CENT
            or total > limits.GAS
        ):
            return {**result, "reason": "fee_budget_exceeded"}
        if order[1] in (0,1):
            from capital_return import BurnPriceUnknown
            from service_capital import Capital

            try:
                with db:
                    saved = json.loads(payload)
                    Capital(db, manager, operator, rpc=rpc).settled(digest, saved['mandate'], rpc,
                        actual_service=saved.get('actual_service'))
            except BurnPriceUnknown:
                # Fees were durably settled by the canonical receipt verifier.
                # Never credit a guessed burn or retry a successful transaction.
                _write(db, ident, 'capital_review')
                return {'status':'REVIEW','reason':'capital_return_price_unverified','tx_hash':'0x'+digest}
            except READ_ERRORS:
                return {'status':'PENDING','reason':'receipt_or_poststate_unverified','tx_hash':'0x'+digest}
        _write(db, ident, "settled")
        return {
            "status": "SETTLED" if order[1] == 1 else "REVERTED",
            "tx_hash": "0x" + digest,
        }
    intent = json.loads(payload)
    m, tx = intent["mandate"], intent["transaction"]
    try:
        if m.get("action") in {"CLAIM", "RECENTER", "TOPUP"}:
            from service_reconciliation import verify

            verified = verify(
                path,
                digest=digest,
                nonce=tx["nonce"],
                tx_hash="0x" + digest,
                sender=operator,
                manager=manager,
                calldata=tx["data"],
                approved=m,
                rpc=rpc,
            )
        else:
            verified = _verify_open(path, digest, tx, m, operator, manager, rpc)
        settlement = verified["settlement"]
        if 'actual_service' in verified:
            intent['actual_service'] = verified['actual_service']
            with db:
                db.execute('UPDATE controller_intents SET payload=? WHERE id=? AND digest=?',
                    (json.dumps(intent,sort_keys=True,allow_nan=False),ident,digest))
        if not all(
            verified.get(flag) is True
            for flag in (
                "within_reserved_fee",
                "within_operation_limit",
                "within_total_gas_budget",
            )
        ):
            _write(db, ident, "fee_review")
        limits.settle(path, **settlement)
        current = db.execute(
            "SELECT * FROM controller_intents WHERE id=?", (ident,)
        ).fetchone()
        return _recover(path, db, current, manager, operator, rpc)
    except READ_ERRORS:
        return {
            "status": "PENDING",
            "reason": "receipt_or_poststate_unverified",
            "tx_hash": "0x" + digest,
        }


def _verify_open(path, digest, tx, m, operator, manager, rpc):
    return reconciliation.verify_bounded(
        path,
        digest=digest,
        nonce=tx["nonce"],
        tx_hash="0x" + digest,
        sender=operator,
        manager=manager,
        calldata=tx["data"],
        rpc=rpc,
        **{
            key: m[key]
            for key in (
                "approved_leg",
                "prior_positions",
                "expected_position",
                "expected_usdc_delta",
                "expected_asset_balances",
            )
        },
    )


def _nonce(rpc, operator, nonce):
    values = [
        fee_budget.quantity(rpc("eth_getTransactionCount", [operator, tag]))
        for tag in ("latest", "pending")
    ]
    if values != [nonce, nonce]:
        raise ValueError("pending/latest nonce mismatch")


def _latest(rpc, clock):
    head = fee_budget.header(rpc, "latest")
    # Mining while a read is in flight must precede its comparison clock.
    stamp = fee_budget.quantity(head["timestamp"])
    age = _time(clock) - stamp
    if age == -1:
        time.sleep(1)
        age = _time(clock) - stamp
    if not 0 <= age <= 60:
        raise ValueError("stale latest block")
    return head


def _stable(rpc, safe, latest):
    """Verify observed numbered checkpoints, not an inevitably advancing tag."""
    for tag, wanted in (
        (safe["number"], safe),
        (latest["number"], latest),
    ):
        actual = fee_budget.header(rpc, tag)
        if any(
            actual[k] != wanted[k]
            for k in ("hash", "number", "timestamp", "baseFeePerGas")
        ):
            raise ValueError("canonical block changed")


def _current(rpc, planner, manager, operator, head):
    pin = {"blockHash": head["hash"], "requireCanonical": True}

    def pinned(method, params):
        if method == "eth_getBlockByNumber" and params == ["safe", False]:
            return head.copy()
        if method in {"eth_getCode", "eth_getBalance", "eth_call"}:
            params = [*params[:-1], pin.copy()]
        return rpc(method, params)

    if not planner._permissions(manager, operator, pin):
        raise ValueError("unsafe latest permissions")
    if planner._view(manager, "priceOracle()", pin)[0] != int(shadow.ORACLE, 16):
        raise ValueError("oracle identity changed")
    value = valuation.collect(manager, rpc=pinned)
    if (
        value["status"] != "complete"
        or value["sequencer"]["passes"] is not True
        or value["assets"]["ETH"]["oracle"]["usable"] is not True
        or value["assets"]["USDC"]["oracle"]["usable"] is not True
        or abs(Decimal(value["assets"]["USDC"]["price_usd"]) - 1) > Decimal(".005")
    ):
        raise ValueError("incomplete or unsafe latest valuation")
    import portfolio

    portfolio.bind(value, inventory.collect(manager, rpc=pinned))
    return value, planner._pools(manager, pin)


def _mandate(candidate, mandate, manager, operator, now, value, pools):
    if not isinstance(mandate, dict) or set(mandate) != {
        "chain_id",
        "manager",
        "operator",
        "action",
        "block_hash",
        "checked_at",
        "expires_at",
        "complete",
        "critical",
        "approved_leg",
        "expected_position",
        "prior_positions",
        "expected_usdc_delta",
        "expected_asset_balances",
        "reserve_usdc",
    }:
        raise ValueError("exact public mandate fields required")
    _fresh(mandate, now)
    for key, wanted in (
        ("chain_id", 8453),
        ("manager", manager),
        ("operator", operator),
        ("action", "OPEN"),
        ("block_hash", candidate["block_hash"]),
    ):
        if mandate[key] != wanted:
            raise ValueError("independent mandate mismatch")
    leg, pos = mandate["approved_leg"], mandate["expected_position"]
    reconciliation._unchanged_positions(
        mandate["prior_positions"], value["_prior_positions"]
    )
    reconciliation._approved_allocate(candidate["calldata"], leg, pos)
    expected = candidate["expected"]
    for key in ("salt", "pool_id", "tick_lower", "tick_upper"):
        if pos[key] != expected[key]:
            raise ValueError("position mismatch")
    if (
        not expected["min_liquidity"]
        <= pos["liquidity_min"]
        <= pos["liquidity_max"]
        <= expected["max_liquidity"]
    ):
        raise ValueError("weaker liquidity bounds")
    delta = reconciliation._interval(
        mandate["expected_usdc_delta"], low=-candidate["principal"], high=-1
    )
    if (
        not expected["usdc_delta_min"]
        <= delta[0]
        <= delta[1]
        <= expected["usdc_delta_max"]
    ):
        raise ValueError("weaker spend bounds")
    assets = mandate["expected_asset_balances"]
    if not isinstance(assets, dict) or not reconciliation.CORE_ASSETS <= assets.keys():
        raise ValueError("missing asset bounds")
    for asset, interval in assets.items():
        if oc.address(asset) != asset or asset == reconciliation.USDC:
            raise ValueError("noncanonical asset")
        high = 2**256 - 1
        reconciliation._interval(interval, low=0, high=high)
    pool = next(p for p in pools if p["pool_id"] == leg["pool_id"])
    stable = pool["key"][:2].index(int(reconciliation.USDC, 16))
    risky_asset = oc.as_address(pool["key"][1 - stable])
    for symbol, address in valuation.TOKENS.items():
        if address in assets and address != risky_asset:
            free = int(value["assets"][symbol]["free_raw"])
            if assets[address] != [free, free]:
                raise ValueError("unrelated asset bounds widened")
    principal = (
        leg["swap_amount_in"]
        + leg["amount0_desired" if stable == 0 else "amount1_desired"]
    )
    reserve = Decimal(mandate["reserve_usdc"])
    if (
        type(candidate["principal"]) is not int
        or principal != candidate["principal"]
        or not 0 < principal <= limits.CAPITAL
        or leg["zero_for_one"] != (stable == 0)
        or not reserve.is_finite()
        or reserve < max(Decimal(0), Decimal(candidate["reserve_usdc"]))
        or Decimal(value["assets"]["USDC"]["free_units"])
        < Decimal(principal) / 10**6 + reserve
    ):
        raise ValueError("principal or dynamic reserve mismatch")


def _call(tx, operator):
    fields = {
        k: hex(tx[k])
        for k in (
            "type",
            "chainId",
            "nonce",
            "value",
            "maxFeePerGas",
            "maxPriorityFeePerGas",
        )
    }
    return dict(
        fields,
        gas=hex(tx["gasLimit"]),
        to=tx["to"],
        data=tx["data"],
        accessList=[],
        **{"from": operator},
    )


def _gate(
    rpc,
    clock,
    mandate,
    safe,
    latest,
    tx,
    fees,
    operator,
    size,
    planner,
    manager,
    candidate,
    baseline,
):
    import capped_recenter

    # One refresh per boundary, never chase a moving tag or sign a replacement.
    _stable(rpc, safe, latest)
    previous = latest
    latest = _latest(rpc, clock)
    if (
        fee_budget.quantity(latest["number"]) < fee_budget.quantity(previous["number"])
        or fee_budget.quantity(latest["number"]) < fee_budget.quantity(safe["number"])
        or fee_budget.quantity(latest["timestamp"])
        < fee_budget.quantity(previous["timestamp"])
        or fee_budget.quantity(latest["timestamp"])
        < fee_budget.quantity(safe["timestamp"])
        or (
            latest["number"] == previous["number"]
            and any(
                latest[k] != previous[k]
                for k in ("hash", "number", "timestamp", "baseFeePerGas")
            )
        )
    ):
        raise ValueError("latest regressed or forked")
    _stable(rpc, safe, latest)
    now = _time(clock)
    _fresh(mandate, now)
    if fee_budget.quantity(rpc("eth_chainId", [])) != 8453:
        raise ValueError("wrong chain")
    _nonce(rpc, operator, tx["nonce"])
    service = mandate["action"] in {"CLAIM", "RECENTER", "TOPUP"}
    if service:
        from service_mandate import execution_cost
        from service_mandate import recheck as service_recheck

        value = service_recheck(
            rpc=rpc,
            read=planner,
            manager=manager,
            operator=operator,
            head=latest,
            candidate=candidate,
            approved=mandate,
            provider=planner.service_evidence,
            now=_time(clock),
        )
        pools = None
        if capped_recenter.is_call(candidate['calldata']) or candidate['action']=='TOPUP':
            from service_capital import Capital

            if type(getattr(planner, 'capital', None)) is not Capital:
                raise ValueError('confirmed capital required')
            planner.capital.check(candidate, mandate, value)
        if execution_cost(mandate, value, Decimal(fees.wei) * Decimal(value["assets"]["ETH"]["price_usd"])
                          * Decimal("1.02") / 10**18) > Decimal(
            mandate["total_cost_upper_usd"]
        ):
            raise ValueError("refreshed service all-in cost exceeded")
    else:
        value, pools = _current(rpc, planner, manager, operator, latest)
    if any(
        value["assets"][a]["free_raw"] != baseline["assets"][a]["free_raw"]
        for a in baseline["assets"]
    ):
        raise ValueError("manager asset balances changed")
    if not service:
        _mandate(candidate, mandate, manager, operator, _time(clock), value, pools)
        if hasattr(planner, 'capital'):
            planner.capital.check(candidate, mandate, value)
    if (
        fee_budget.quantity(latest["baseFeePerGas"]) + fees.priority > fees.max_fee
        or Decimal(value["assets"]["ETH"]["price_usd"]) * 102000000 * fees.wei
        > limits.CENT
    ):
        raise _GateRefusal("final_fee_drift")
    pin = {"blockHash": latest["hash"], "requireCanonical": True}
    # The independent OPEN calculations must be rerun at both refreshed pins;
    # checkOp and an exact eth_call alone do not enforce USD/depth/poststate policy.
    from mandate import recheck

    if not service:
        recheck(
            rpc=rpc,
            read=planner,
            manager=manager,
            operator=operator,
            head=latest,
            pools=pools,
            approved=mandate,
        )
    if fee_budget.quantity(rpc("eth_getBalance", [operator, pin])) < fees.wei:
        raise ValueError("gas balance changed")
    extra = 0
    for signature, n in (
        ("getL1FeeUpperBound(uint256)", size),
        ("getOperatorFee(uint256)", fees.gas),
    ):
        data = shadow.encode(signature, n)
        extra += oc.words(
            rpc("eth_call", [{"to": fee_budget.GPO, "data": data}, pin]), 1
        )[0]
    if 2 * extra + fees.gas * fees.max_fee > fees.wei:
        raise _GateRefusal("final_fee_drift")
    exact = _call(tx, operator)
    if fee_budget.quantity(rpc("eth_estimateGas", [exact, pin])) > fees.gas:
        raise ValueError("latest gas exceeds signed limit")
    if rpc("eth_call", [exact, pin]) != "0x":
        raise ValueError("exact latest simulation failed")
    _stable(rpc, safe, previous)
    _stable(rpc, safe, latest)
    _nonce(rpc, operator, tx["nonce"])
    finished = _time(clock)
    _fresh(mandate, finished)
    safe_age = finished - fee_budget.quantity(safe["timestamp"])
    latest_age = finished - fee_budget.quantity(latest["timestamp"])
    if finished < now or min(safe_age, latest_age) < 0:
        raise ValueError("regressed admission clock")
    if safe_age > 300 or latest_age > 60:
        raise _GateRefusal("final_snapshot_expired")
    return finished, latest


class _Vote:
    """One paid, identity-bound selection under the existing controller lock."""

    def __init__(
        self, db, advisor, clock, source, openings=(), mandates=(), entry_pools=()
    ):
        self.db, self.advisor, self.clock, self.source = db, advisor, clock, source
        self.entry_pools = entry_pools
        self.openings, self.mandates = openings, mandates
        self.used = False
        self.empty_menu = False
        self.opening = None
        self.refusal_reason = None

    def __call__(self, candidates, value, pools, mandates):
        from ai_choice import choose

        if (
            self.used
            or len(candidates) != len(mandates)
            or len(self.openings) != len(self.mandates)
        ):
            raise ValueError("invalid portfolio vote")
        self.used = True
        options = [*self.openings, *candidates]
        approved = [*self.mandates, *mandates]
        if not options:
            self.empty_menu = True
            return None
        # Service evidence covers occupied pools only. Keep its richer typed
        # models and add unoccupied OPEN pools from the independently checked set.
        covered = {p["pool_id"] if isinstance(p, dict) else p.pool_id for p in pools}
        pools = [*pools, *(p for p in self.entry_pools if p["pool_id"] not in covered)]
        target = getattr(self.source, "report", None)
        if isinstance(target, dict):
            target.pop("ai_local_refusal", None)
        selected = choose(
            self.db,
            options,
            value,
            approved,
            self.advisor,
            self.clock,
            pools=pools,
            report=None,  # Each aligned mandate carries its own validated report.
        )
        if selected is None:
            for m in approved:
                own = m.get("_ai_report") if isinstance(m, dict) else None
                if isinstance(own, dict):
                    for label in ("news_hold", "ai_local_refusal"):
                        if label in own:
                            if isinstance(target, dict):
                                target[label] = own[label]
                            if own[label] in ("ai_window_expired", "ai_sources_stale", "ai_clock_invalid"):
                                self.refusal_reason = own[label]
            return None
        if any(selected is item for item in candidates):
            return selected
        if not any(selected is item for item in self.openings):
            raise ValueError("unbound selection")
        self.opening = selected
        return None


def _open_terms(
    candidate,
    risk_check,
    manager,
    operator,
    clock,
    value,
    pools,
    safe,
    latest,
    rpc,
    spent,
    used,
    seq,
):
    if (
        candidate["action"] != "OPEN"
        or candidate["block_hash"] != safe["hash"]
        or candidate["block"] != fee_budget.quantity(safe["number"])
    ):
        raise ValueError("inconsistent opening")
    risk_now = _time(clock)
    mandate = deepcopy(
        risk_check(
            deepcopy(candidate), manager=manager, operator=operator, now=risk_now
        )
    )
    _mandate(candidate, mandate, manager, operator, _time(clock), value, pools)
    call = {"from": operator, "to": manager, "data": candidate["calldata"]}
    quote = fee_budget.estimate(
        call,
        safe["number"],
        Decimal(value["assets"]["ETH"]["price_usd"]),
        rpc=rpc,
        spent_wei=spent,
    )
    fees = dispatch.cap(quote, fee_budget.quantity(latest["baseFeePerGas"]))
    if spent + fees.wei > limits.GAS or used + candidate["principal"] > limits.CAPITAL:
        raise ValueError("cumulative budget exhausted")
    tx = {
        "type": 2,
        "chainId": 8453,
        "nonce": seq,
        "gasLimit": fees.gas,
        "maxFeePerGas": fees.max_fee,
        "maxPriorityFeePerGas": fees.priority,
        "to": manager,
        "value": 0,
        "data": candidate["calldata"],
        "accessList": [],
    }
    return mandate, tx, fees, quote


def _admit(
    path,
    db,
    manager,
    operator,
    risk_check,
    sign,
    post,
    rpc,
    clock,
    advisor=None,
    risk_source=None,
    service_check=None,
    service_evidence=None,
    capital=None,
):
    now = _time(clock)
    spent, used, confirmed, seq = db.execute(
        "SELECT coalesce(sum(paid),0),coalesce(sum(principal),0),max(confirmed),count(*) FROM orders"
    ).fetchone()
    if db.execute(
        "SELECT 1 FROM orders WHERE confirmed IS NULL OR success!=1 OR paid>ceiling"
    ).fetchone():
        return {"status": "REVIEW", "reason": "unresolved_or_failed_journal"}
    last = db.execute("SELECT max(created) FROM controller_intents").fetchone()[0]
    if any(t is not None and now - t < 3600 for t in (last, confirmed)):
        return {"status": "HOLD", "reason": "action_cooldown"}
    _nonce(rpc, operator, seq)
    planner = _planner(rpc)
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='service_capital'").fetchone():
        from service_capital import Capital

        planner.capital = capital if capital is not None else Capital(db, manager, operator, rpc=rpc)
    candidate = planner.prepare(
        manager,
        operator,
        now=now,
        live=True,
        **({"options": True} if advisor is not None else {}),
    )
    if candidate["action"] != "OPEN":
        return {"status": "HOLD", "reason": "entry_not_open"}
    safe = fee_budget.header(rpc, hex(candidate["block"]))
    if safe["hash"] != candidate["block_hash"]:
        raise ValueError("entry snapshot changed")
    latest = _latest(rpc, clock)
    if fee_budget.quantity(latest["number"]) < fee_budget.quantity(
        safe["number"]
    ) or fee_budget.quantity(latest["timestamp"]) < fee_budget.quantity(
        safe["timestamp"]
    ):
        raise ValueError("latest precedes safe")
    _stable(rpc, safe, latest)
    value, pools = _current(rpc, planner, manager, operator, latest)
    terms = []
    contexts = []
    openings = []
    options = (
        candidate.pop("options", [candidate]) if advisor is not None else [candidate]
    )
    for item in options:
        try:
            checked = _open_terms(
                item,
                risk_check,
                manager,
                operator,
                clock,
                value,
                pools,
                safe,
                latest,
                rpc,
                spent,
                used,
                seq,
            )
            if hasattr(planner, 'capital'):
                planner.capital.check(item, checked[0], value)
        except ValueError:
            if advisor is None:
                raise
            continue
        openings.append(item)
        terms.append(checked)
        if advisor is not None:
            m, _, fees, quote = checked
            contexts.append(
                dict(
                    m,
                    total_cost_upper_usd=str(
                        Decimal(fees.wei)
                        * Decimal(quote["eth_usd"])
                        * Decimal("1.02")
                        / 10**18
                    ),
                    _ai_report=deepcopy(getattr(risk_source, "report", None)),
                )
            )
    if not openings:
        return {"status": "HOLD", "reason": "entry_not_open"}
    index = 0
    if advisor is not None:
        # Context metadata never enters the exact execution mandate.
        vote = _Vote(db, advisor, clock, risk_source, openings, contexts, pools)
        if (
            value.get("positions")
            and callable(service_check)
            and callable(service_evidence)
        ):
            from service_execution import admit

            observed = _observe_service(
                db,
                {"status": "HOLD", "reason": "entry_not_open"},
                manager,
                operator,
                rpc,
                clock,
            )["service_observation"]
            if observed.get("block_hash") == safe["hash"]:
                serviced = admit(
                    path,
                    db,
                    observed,
                    manager,
                    operator,
                    check=service_check,
                    provider=service_evidence,
                    select=vote,
                    capital=capital,
                    advisor=advisor,
                    risk_source=risk_source,
                    sign=sign,
                    post=post,
                    rpc=rpc,
                    clock=clock,
                )
                if serviced["status"] != "HOLD" or (vote.used and vote.opening is None):
                    return {**serviced, "service_observation": observed}
                if vote.used and serviced.get("reason") != "ai_hold":
                    raise ValueError("unexpected service result")
        if not vote.used:
            from ai_choice import MAX_AGE
            from service_provider import PREVIEW_SECONDS

            context = value
            preview = getattr(type(service_evidence), "open_claim_preview", None)
            if (len(value.get("positions", [])) == 1 and callable(preview)
                    and not getattr(service_evidence, "reason_codes", None)
                    and all(type(m["expires_at"]) is int and m["expires_at"] > _time(clock) + PREVIEW_SECONDS + MAX_AGE + 2 for m in contexts)):
                context = preview(service_evidence, deepcopy(value), deepcopy(latest))
            vote([], context, pools, [])
        if vote.opening is None:
            return {"status": "HOLD", "reason": vote.refusal_reason or "ai_hold"}
        index = next(i for i, item in enumerate(openings) if item is vote.opening)
    candidate = openings[index]
    mandate, tx, fees, quote = terms[index]
    timestamp, latest = _gate(
        rpc,
        clock,
        mandate,
        safe,
        latest,
        tx,
        fees,
        operator,
        quote["unsigned_tx_size_envelope"],
        planner,
        manager,
        candidate,
        value,
    )
    return _execute(
        path,
        db,
        manager,
        operator,
        sign,
        post,
        rpc,
        clock,
        candidate,
        mandate,
        tx,
        fees,
        quote,
        safe,
        latest,
        planner,
        value,
        timestamp,
    )


def _require_signer_support(candidate, transaction, *, bounded_move=None, topup_policy=None,
                            manager=None, operator=None):
    """Only a fully revalidated, exact bounded-move policy can cross this gate."""
    import capped_recenter

    if candidate.get('action') == 'TOPUP':
        if candidate['calldata'] != transaction.get('data') or not isinstance(topup_policy,dict):
            raise ValueError('topup operation mismatch')
        signer.validate_signing_policy(transaction,approved_transaction=deepcopy(transaction),
            expected_sender=operator,manager=manager,operation='allocate',action='TOPUP',topup=deepcopy(topup_policy))
        return
    if capped_recenter.is_call(candidate['calldata']) or capped_recenter.is_call(transaction.get('data')):
        if candidate['action'] != 'RECENTER' or candidate['calldata'] != transaction.get('data'):
            raise ValueError('capped operation mismatch')
        signer.validate_signing_policy(transaction, approved_transaction=deepcopy(transaction),
            expected_sender=operator, manager=manager, operation='moveLiquidity', bounded_move=bounded_move)


def _move_policy(*, candidate, mandate, planner, rpc, safe, latest, manager,
                 operator, tx, fees, quote, value, timestamp, clock):
    import bounded_signing
    import capped_adapter

    started = _time(clock)
    result = capped_adapter.inspect_execution(
        candidate=deepcopy(candidate), approved=deepcopy(mandate),
        original=deepcopy(planner.capped_original), check=planner.capped_check,
        history=deepcopy(planner.capped_history), provider=planner.service_evidence,
        rpc=rpc, read=planner, safe=safe, latest=latest, manager=manager,
        operator=operator, now=started, transaction=deepcopy(tx),
        fees=fees, capital=planner.capital, value=value)
    certificate = bounded_signing.prepare(result, fees=fees, quote=quote,
        mandate=mandate, capital=planner.capital)
    _require_signer_support(candidate, tx, bounded_move=certificate,
                            manager=manager, operator=operator)
    final_now = _move_boundary(rpc, safe, latest, operator, tx, mandate,
        planner.capped_original, certificate, max(timestamp, started), clock)
    return certificate, final_now


def _move_boundary(rpc, safe, latest, operator, tx, mandate, original,
                   certificate, started, clock):
    # Slow Python/Node work cannot outlive numbered pins, nonce or authority.
    _stable(rpc, safe, latest)
    observed = fee_budget.header(rpc, 'latest')
    if (fee_budget.quantity(observed['number']) < fee_budget.quantity(latest['number'])
            or fee_budget.quantity(observed['timestamp']) < fee_budget.quantity(latest['timestamp'])):
        raise ValueError('latest regressed at funds boundary')
    _stable(rpc, latest, observed)
    _nonce(rpc, operator, tx['nonce'])
    final_now = _time(clock)
    _fresh(mandate, final_now)
    _fresh(original, final_now)
    safe_age = final_now-fee_budget.quantity(safe['timestamp'])
    latest_age = final_now-fee_budget.quantity(latest['timestamp'])
    if (final_now < started or final_now < fee_budget.quantity(observed['timestamp'])
            or min(safe_age,latest_age) < 0 or safe_age > 300 or latest_age > 60
            or final_now >= int(certificate['intent']['expires_at'])):
        raise ValueError('move snapshot expired or clock regressed at funds boundary')
    return final_now


def _topup_boundary(rpc,clock,mandate,safe,latest,tx,operator,started):
    """Native policy checks may be slow: rebind time/pins/nonce before funds."""
    _stable(rpc,safe,latest)
    observed=_latest(rpc,clock)
    if (fee_budget.quantity(observed['number'])<fee_budget.quantity(latest['number'])
            or fee_budget.quantity(observed['timestamp'])<fee_budget.quantity(latest['timestamp'])):
        raise ValueError('topup latest regressed at funds boundary')
    _stable(rpc,latest,observed)
    _nonce(rpc,operator,tx['nonce'])
    now=_time(clock);_fresh(mandate,now)
    if (now<started or now>=mandate['expires_at'] or now-fee_budget.quantity(safe['timestamp'])>300
            or now-fee_budget.quantity(latest['timestamp'])>60):
        raise ValueError('topup snapshot expired at funds boundary')
    return now


def _execute(
    path,
    db,
    manager,
    operator,
    sign,
    post,
    rpc,
    clock,
    candidate,
    mandate,
    tx,
    fees,
    quote,
    safe,
    latest,
    planner,
    value,
    timestamp,
):
    import capped_recenter

    bounded_move = None
    topup_certificate = None
    if candidate.get('action')=='TOPUP':
        try:
            from live_runner import topup_policy
            import bounded_signing

            mandate['topup_signing']=dict(deepcopy(mandate['topup_signing_base']),
                max_gas=str(fees.gas),max_fee=str(fees.max_fee),max_priority=str(fees.priority),
                costs=bounded_signing.costs(fees=fees,quote=quote,mandate=mandate,
                    capital=planner.capital,eth_price_usd=value['assets']['ETH']['price_usd']))
            topup_certificate=topup_policy(candidate,mandate,manager,operator)
            _require_signer_support(candidate,tx,topup_policy=topup_certificate,manager=manager,operator=operator)
            timestamp=_topup_boundary(rpc,clock,mandate,safe,latest,tx,operator,timestamp)
            mandate['topup_policy']=deepcopy(topup_certificate)
        except (ValueError,TypeError,KeyError,AttributeError,ImportError):
            return {'status':'HOLD','reason':'topup_signer_unsupported'}
    elif capped_recenter.is_call(candidate['calldata']):
        try:
            bounded_move, timestamp = _move_policy(candidate=candidate, mandate=mandate,
                planner=planner, rpc=rpc, safe=safe, latest=latest, manager=manager,
                operator=operator, tx=tx, fees=fees, quote=quote, value=value,
                timestamp=timestamp, clock=clock)
        except (ValueError, KeyError, TypeError, AttributeError):
            return {'status': 'HOLD', 'reason': 'capped_validation_failed'}
    else:
        try:
            _require_signer_support(candidate, tx)
        except ValueError:
            reason = 'topup_settlement_unavailable' if candidate.get('action') == 'TOPUP' else 'capped_signer_unsupported'
            return {'status': 'HOLD', 'reason': reason}
    payload = json.dumps(
        {"mandate": mandate, "transaction": tx}, sort_keys=True, allow_nan=False
    )
    with db:
        ident = db.execute(
            "INSERT INTO controller_intents(created,payload,stage) VALUES(?,?,'signing')",
            (timestamp, payload),
        ).lastrowid
    policy = {
        "approved_transaction": deepcopy(tx),
        "expected_sender": operator,
        "manager": manager,
        "operation": {"OPEN": "allocate", "TOPUP": "allocate", "CLAIM": "claimFees", "RECENTER": "recenter"}[
            candidate["action"]
        ],
    }
    if topup_certificate is not None:
        policy['topup']=deepcopy(topup_certificate)
        policy['action']='TOPUP'
    if bounded_move is not None:
        policy.update(operation='moveLiquidity', bounded_move=bounded_move)
    try:
        signed = sign(deepcopy(tx), **deepcopy(policy))
        checked = signer.validate_signed_transaction(
            signed["raw_transaction"], **policy
        )
        raw = bytes.fromhex(checked["raw_transaction"][2:])
        digest = oc.digest(raw)
        if checked["transaction_hash"] != "0x" + digest:
            raise ValueError("signed digest mismatch")
        _write(db, ident, "signed", digest)
        try:
            timestamp, latest = _gate(
                rpc,
                clock,
                mandate,
                safe,
                latest,
                tx,
                fees,
                operator,
                quote["unsigned_tx_size_envelope"],
                planner,
                manager,
                candidate,
                value,
            )
        except _GateRefusal as exc:
            if candidate["action"] != "OPEN":
                raise
            return _reject_unposted(
                db, ident, payload, digest, str(exc), manager, operator
            )
        if bounded_move is not None:
            refreshed, timestamp = _move_policy(candidate=candidate, mandate=mandate,
                planner=planner, rpc=rpc, safe=safe, latest=latest, manager=manager,
                operator=operator, tx=tx, fees=fees, quote=quote, value=value,
                timestamp=timestamp, clock=clock)
            # Reparse the same signed bytes against the fresh independent policy.
            policy['bounded_move'] = refreshed
            signer.validate_signed_transaction(signed['raw_transaction'], **policy)
            timestamp = _move_boundary(rpc, safe, latest, operator, tx, mandate,
                planner.capped_original, refreshed, timestamp, clock)
        if topup_certificate is not None:
            mandate['topup_signing']['costs']=bounded_signing.costs(fees=fees,quote=quote,
                mandate=mandate,capital=planner.capital,eth_price_usd=value['assets']['ETH']['price_usd'])
            refreshed=topup_policy(candidate,mandate,manager,operator)
            _require_signer_support(candidate,tx,topup_policy=refreshed,manager=manager,operator=operator)
            policy['topup']=deepcopy(refreshed)
            signer.validate_signed_transaction(signed['raw_transaction'],**policy)
            mandate['topup_policy']=deepcopy(refreshed)
            timestamp=_topup_boundary(rpc,clock,mandate,safe,latest,tx,operator,timestamp)
        # Persist the FINAL refreshed expectation before reservation/transport.
        # The signature is unchanged; only independently rechecked evidence moves.
        payload = json.dumps({'mandate': mandate, 'transaction': tx}, sort_keys=True, allow_nan=False)
        with db:
            db.execute('UPDATE controller_intents SET payload=? WHERE id=?', (payload, ident))
        # once commits its reservation before invoking the sole post callback.
        row = (ident, timestamp, payload, "signed", digest)
        try:
            dispatch.once(
                path, timestamp, tx["nonce"], candidate["principal"], fees, raw, post
            )
        except READ_ERRORS:
            return _recover(path, db, row, manager, operator, rpc)
        return _recover(path, db, row, manager, operator, rpc)
    except READ_ERRORS:
        return {"status": "REVIEW", "reason": "signing_or_final_gate_failed"}


def _cycle_capital(db, path, manager, operator, rpc, transport):
    """Prime canonical origin before acquiring admission state or a risk TTL.

    Observer-safe is an independent read, not a mutation of the transport's
    admission checkpoint. A failed origin never authorizes capped alternatives;
    their normal check still fails, without suppressing unrelated valid CLAIMs.
    """
    from capital_origin import JournalSource
    from service_capital import Capital

    if not db.execute("SELECT 1 FROM sqlite_master WHERE name='service_capital'").fetchone():
        return None
    observer = getattr(transport, 'refresh_observer_safe', None)
    def origin_rpc(method, args):
        if method == 'eth_getBlockByNumber' and args == ['safe', False] and callable(observer):
            return observer()
        return rpc(method, args)
    capital = Capital(db, manager, operator,
        origin=JournalSource(path, rpc=origin_rpc, snapshot_cache=True), rpc=rpc)
    try:
        capital.load()
    except READ_ERRORS:
        pass
    return capital


def _observe_service(db, result, manager, operator, rpc, clock):
    """Append evidence only after recovery/admission has stopped under our flock.

    This is not a planner or an admission input. In particular, action cooldown
    throttles transactions, not LP observations. A failed observer cannot undo a
    settlement or replace an unresolved recovery result.
    """
    if result["status"] != "SETTLED" and not (
        result["status"] == "HOLD"
        and result.get("reason") in {"entry_not_open", "action_cooldown"}
    ):
        return result
    try:
        observation = service_history.observe(
            db, manager, operator, rpc=rpc, now=_time(clock)
        )
    except Exception:  # noqa: BLE001 -- preserve settlement on observer failure.
        observation = {
            "read_only": True,
            "live_authorized": False,
            "missing_prerequisites": service_history.MISSING.copy(),
            "decision": {
                "action": "REVIEW",
                "reason": "observation_read_failed",
                "execution_authorized": False,
                "live_authorized": False,
                "calldata": None,
                "call": None,
                "principal": 0,
            },
        }
    return {**result, "service_observation": observation}


def run(
    db,
    manager,
    operator,
    *,
    risk_check,
    sign,
    post,
    rpc,
    clock,
    service_check=None,
    service_evidence=None,
    advisor=None,
    risk_source=None,
):
    """One OPEN/service/recovery cycle; history remains non-authorizing."""
    path = Path(db).resolve(strict=True)
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return {"status": "BUSY", "reason": "exclusive_controller_lock"}
        manager, operator = oc.address(manager), oc.address(operator)
        if (
            manager in (oc.ZERO, inventory.IMPLEMENTATION)
            or operator == oc.ZERO
            or manager == operator
        ):
            raise ValueError("invalid independent identities")
        if not all(callable(fn) for fn in (risk_check, sign, post, rpc, clock)):
            raise ValueError("explicit callbacks required")
        transport = rpc

        def read(method, params):
            if method not in READS:
                raise ValueError("read-only controller transport")
            try:
                return transport(method, params)
            except _GateRefusal:
                # Only predicates evaluated here can certify an unposted refusal.
                raise ValueError("unverified transport failure") from None

        with closing(limits.connect(path)) as journal:
            journal.execute("PRAGMA synchronous=FULL")
            _schema(journal, manager, operator)
            pending = None
            for row in journal.execute(
                "SELECT * FROM controller_intents WHERE stage IS NULL OR stage!='settled' ORDER BY id"
            ).fetchall():
                if row[3] in {"reviewed_unposted", "rejected_unposted"}:
                    try:
                        _unposted(journal, row, manager, operator)
                    except READ_ERRORS:
                        return {"status": "REVIEW", "reason": "invalid_unposted_intent"}
                elif row[3] not in {"signing", "signed", "reserved", "fee_review", "capital_review"}:
                    return {"status": "REVIEW", "reason": "unknown_intent_stage"}
                elif pending is None:
                    pending = row
            capital = None
            if pending:
                result = _recover(path, journal, pending, manager, operator, read)
            else:
                if callable(service_check) and callable(service_evidence):
                    capital = _cycle_capital(journal, path, manager, operator, read, transport)
                result = _admit(
                    path,
                    journal,
                    manager,
                    operator,
                    risk_check,
                    sign,
                    post,
                    read,
                    clock,
                    advisor,
                    risk_source,
                    service_check,
                    service_evidence,
                    capital,
                )
            result = _observe_service(journal, result, manager, operator, read, clock)
            if (
                not pending
                and result["status"] == "HOLD"
                and result.get("reason") == "entry_not_open"
                and callable(service_check)
                and callable(service_evidence)
            ):
                from service_execution import admit

                serviced = admit(
                    path,
                    journal,
                    result["service_observation"],
                    manager,
                    operator,
                    check=service_check,
                    provider=service_evidence,
                    capital=capital,
                    advisor=advisor,
                    **(
                        {"select": _Vote(journal, advisor, clock, risk_source)}
                        if advisor is not None
                        else {}
                    ),
                    risk_source=risk_source,
                    sign=sign,
                    post=post,
                    rpc=read,
                    clock=clock,
                )
                return {
                    **serviced,
                    "service_observation": result["service_observation"],
                }
            return result
    except READ_ERRORS as exc:
        result = {"status": "HOLD", "reason": "admission_failed"}
        if type(exc) is ValueError and len(exc.args) == 1 and type(exc.args[0]) is str:
            code = CHECK_FAILURES.get(exc.args[0])
            if code:
                result["check_failed"] = code
        if isinstance(exc, OSError):
            result["check_failed"] = "io"
        if isinstance(exc, sqlite3.Error):
            result["check_failed"] = "journal"
        return result
    finally:
        os.close(fd)
