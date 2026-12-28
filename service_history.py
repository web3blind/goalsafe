"""Durable, read-only LP observations; NOT a servicing/execution controller.

observe(db, manager, operator, *, rpc, now) uses the caller's existing open SQLite
connection, under its exclusive lifecycle lock AFTER recovery. The connection must
have no pending transaction. This function owns/commits one transaction, creates
only goalsafe_service_history_v1, and never opens a database or reads orders/intents.
RPC is mandatory: result-returning read-only transport with EIP-1898 support.

Result inventory/valuation share one safe header. positions is the servicing.py
history shape plus generation/outside_observations. last_run_at is the PREVIOUS
observation attempt (including HOLD/REVIEW); observed_at is this attempt. All retained
headers are checked against canonical number/hash/time before extending history.
The last 64 consecutive outside samples are retained; gaps outside 60..3600 seconds,
re-entry, geometry/liquidity/opening changes, reorgs and failed reads reset evidence.
Missed intra-sample re-entries cannot be proven absent by sampling.

Integration: first call observe under the recovered controller lock, then supply
its inventory, valuation and positions to servicing.prepare with independently
validated pools, policy, risk_stop and durable action/planner journal timestamps.
last_action_at deliberately stays None: observation cannot prove the last claim or
recenter. Merge reconciled action times, dropping samples at/before that action;
use max(previous observation attempt, actual planner run) for the throttle. Do not
call the planner twice on duplicate blocks. Operator identity scopes history, not
permissions. No fee/cost evidence, forecasts, permissions or execution admission
are synthesized. The decision is always HOLD/REVIEW, explicitly non-authorizing,
without calldata/call. service_execution now performs that integration under the
controller lock with a separate durable planner timestamp, independent mandate
and current economics/stateful-simulation provider. This module remains evidence
only; its last_run_at is still an observation timestamp, not servicing authority.
"""

import json
import sqlite3

import requests

import inventory
import oracle_check as oc
import valuation

TABLE = "goalsafe_service_history_v1"
MAX_SAMPLES = 64
MISSING = [
    "verified_pool_risk_horizon_and_economics",
    "servicing_policy_and_portfolio_risk_stop",
    "reconciled_last_action_and_planner_times",
    "current_claim_proceeds_and_total_cost_if_claiming",
    "independent_permissions_admission_and_postcondition_checks",
]
GENERATION = (
    "pool_id",
    "currency0",
    "currency1",
    "fee",
    "tick_spacing",
    "hooks",
    "tick_lower",
    "tick_upper",
    "liquidity",
    "opened_at",
)


def _header(rpc, block):
    head = rpc("eth_getBlockByNumber", [block, False])
    valuation._head_valid(head)
    if head["hash"] == "0x" + "0" * 64:
        raise ValueError("zero block hash")
    if block != "safe" and int(head["number"], 16) != int(block, 16):
        raise ValueError("wrong canonical height")
    return head


def _snapshot(manager, rpc, now):
    head = _header(rpc, "safe")
    timestamp = int(head["timestamp"], 16)
    refresh = getattr(rpc, "refresh_observer_safe", None)
    if now - timestamp > 120 and callable(refresh):
        # Only before collecting evidence; no retry on invalid/future headers.
        newer = _header(lambda *_: refresh(), "safe")
        if newer == head:
            raise ValueError("safe_stale")
        if (int(newer["number"], 16) <= int(head["number"], 16)
                or int(newer["timestamp"], 16) <= timestamp or newer["hash"] == head["hash"]):
            raise ValueError("inconsistent snapshot")
        head = newer
        timestamp = int(head["timestamp"], 16)
    if not 0 <= now - timestamp <= 120:
        raise ValueError("safe_stale" if now >= timestamp else "safe_future")
    ref = {"blockHash": head["hash"], "requireCanonical": True}

    def pinned(method, params):
        if method == "eth_getBlockByNumber" and params == ["safe", False]:
            return head.copy()
        if method in {"eth_getCode", "eth_getBalance", "eth_call"}:
            if params[-1] not in (head["number"], ref):
                raise ValueError("unpinned read")
            params = [*params[:-1], ref.copy()]
        elif method not in {"eth_chainId", "eth_getBlockByNumber"}:
            raise ValueError("read-only transport")
        result = rpc(method, params)
        expected = dict if method == "eth_getBlockByNumber" else str
        if not isinstance(result, expected):
            raise TypeError("invalid RPC result type")
        return result

    inv = inventory.collect(manager, rpc=pinned)
    value = valuation.collect(manager, rpc=pinned)
    if (inv["block"], inv["block_hash"]) != (value["block"], value["block_hash"]):
        raise ValueError("inconsistent snapshot")
    return head, inv, value


def _canonical(previous, rpc):
    checked = {}
    if previous.get("block") is not None:
        h = _header(rpc, hex(previous["block"]))
        identity = (h["hash"], int(h["timestamp"], 16))
        if identity != (previous["block_hash"], previous["block_timestamp"]):
            return False
        checked[previous["block"]] = identity
    for position in previous.get("positions", {}).values():
        for sample in position["observations"]:
            number = sample["block"]
            if number not in checked:
                h = _header(rpc, hex(number))
                checked[number] = (h["hash"], int(h["timestamp"], 16))
            if checked[number] != (sample["block_hash"], sample["timestamp"]):
                return False
    return True


def _positions(inv, timestamp, previous, canonical):
    positions = {}
    for row in inv["positions"]:
        old = previous.get("positions", {}).get(row["salt"], {}) if canonical else {}
        generation = {k: row[k] for k in GENERATION}
        samples = (
            old.get("observations", []) if old.get("generation") == generation else []
        )
        sample = {
            "block": inv["block"],
            "block_hash": inv["block_hash"],
            "timestamp": timestamp,
            "tick": row["current_tick"],
        }
        outside = not row["tick_lower"] <= row["current_tick"] < row["tick_upper"]
        if samples and samples[-1] == sample:
            pass  # Repeated safe block never supplies another confirmation.
        elif not outside:
            samples = []
        elif (
            samples
            and sample["block"] > samples[-1]["block"]
            and 60 <= timestamp - samples[-1]["timestamp"] <= 3600
        ):
            samples = [*samples, sample][-MAX_SAMPLES:]
        else:
            samples = [sample]
        positions[row["salt"]] = {
            "opened_at": row["opened_at"],
            "last_action_at": None,
            "generation": generation,
            "observations": samples,
            "outside_observations": len(samples),
        }
    return positions


def _read_observation(manager, rpc, now, previous):
    head, inv, value = _snapshot(manager, rpc, now)
    block, timestamp = int(head["number"], 16), int(head["timestamp"], 16)
    if previous.get("block") is not None and block < previous["block"]:
        raise ValueError("safe head regression")
    if previous.get("block_hash") == head["hash"] and previous["block"] != block:
        raise ValueError("block hash reused at another height")
    canonical = _canonical(previous, rpc)
    positions = _positions(inv, timestamp, previous, canonical)
    final = _header(rpc, head["number"])
    if final != head:
        raise ValueError("safe block changed")
    duplicate = (previous.get("block"), previous.get("block_hash")) == (
        block,
        head["hash"],
    )
    reason = "missing_service_prerequisites"
    action = "REVIEW" if positions else "HOLD"
    if not canonical:
        reason = "canonical_history_reset"
    elif duplicate:
        action, reason = "HOLD", "duplicate_safe_block"
    elif not positions:
        reason = "no_open_positions"
    return (
        {
            "block": block,
            "block_hash": head["hash"],
            "block_timestamp": timestamp,
            "positions": positions,
            "inventory": inv,
            "valuation": value,
        },
        action,
        reason,
    )


def observe(db, manager, operator, *, rpc, now):
    """Commit one sanitized observation attempt. See module integration contract.

    Input/connection misuse and SQLite failures raise (never commit caller work).
    Read/validation failures persist REVIEW with empty evidence, no exception text.
    Caller must not interpret successful persistence as financial authorization.
    """
    if not isinstance(db, sqlite3.Connection) or db.in_transaction:
        raise ValueError("idle caller SQLite connection required")
    if type(now) is not int or now < 0 or not callable(rpc):
        raise ValueError("explicit clock and read transport required")
    manager, operator = oc.address(manager), oc.address(operator)
    if manager in (oc.ZERO, inventory.IMPLEMENTATION) or operator == oc.ZERO:
        raise ValueError("explicit manager and operator required")
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute(
            f"CREATE TABLE IF NOT EXISTS {TABLE} ("
            "id INTEGER PRIMARY KEY, manager TEXT NOT NULL, operator TEXT NOT NULL, "
            "observed_at INTEGER NOT NULL, payload TEXT NOT NULL)"
        )
        cursor = db.execute(
            f"SELECT observed_at, payload FROM {TABLE} "
            "WHERE manager=? AND operator=? ORDER BY id DESC LIMIT 1",
            (manager, operator),
        )
        row = cursor.fetchone()
        last = row[0] if row else None
        previous = json.loads(row[1]) if row else {}
        state = {
            "block": None,
            "block_hash": None,
            "positions": {},
            "inventory": None,
            "valuation": None,
        }
        try:
            if last is not None and now < last:
                raise ValueError("clock regression")
            state, action, reason = _read_observation(manager, rpc, now, previous)
        except (
            ValueError,
            KeyError,
            TypeError,
            OverflowError,
            requests.RequestException,
        ) as exc:
            detail = "snapshot_invalid"
            if isinstance(exc, requests.RequestException) or exc.args == ("PUBLIC_RPC_UNAVAILABLE",):
                detail = "rpc_unavailable"
            elif exc.args in (("safe_stale",), ("safe_future",)):
                detail = exc.args[0]
            elif exc.args in (("BASE_SAFE_STALE",), ("FINALITY_STALE",)):
                detail = "checkpoint_age"
            # RPC errors may contain identities/URLs; never persist/return them.
            action, reason = "REVIEW", "observation_read_failed"
        result = {
            **state,
            "observed_at": now,
            "last_run_at": last,
            "read_only": True,
            "live_authorized": False,
            "missing_prerequisites": MISSING.copy(),
            "decision": {
                "action": action,
                "reason": reason,
                **({"read_failure": detail} if reason == "observation_read_failed" else {}),
                "execution_authorized": False,
                "live_authorized": False,
                "calldata": None,
                "call": None,
                "principal": 0,
            },
        }
        # Never move the durable throttle backwards on clock regression.
        db.execute(
            f"INSERT INTO {TABLE} (manager, operator, observed_at, payload) "
            "VALUES (?, ?, ?, ?)",
            (
                manager,
                operator,
                max(now, last or 0),
                json.dumps(result, sort_keys=True),
            ),
        )
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
    return result
