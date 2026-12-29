"""Offline, read-only Base Volatile maintenance proposals; never execution.

prepare(manager, operator, *, now, history) -> dict. No implicit clock, transport,
file I/O or account discovery. manager/operator are explicit public addresses.
Snapshots of post-state work equally for allocate and atomic swap+mint positions;
opening events, pre-swap amounts and historic intent are neither used nor inferred.

History contract (trusted caller envelope, not a persisted file owned here):
* manager, operator: exact explicit identities; inventory: inventory.collect()
  report; valuation: valuation.collect() report from the SAME safe block, including
  integer block and timestamp. Inventory may come from its pinned collection path.
  The collector redacts identities, so their actual manager binding is the caller's
  responsibility. This module cross-checks salts, pool-key hashes, geometry and
  principal amounts, but does not authenticate a collector or RPC provider.
* pools: sequence of decision.Pool; policy: decision.Policy. Caller establishes
  verified/authorized markets, event vetoes, depth and forecasts. Pool history
  observed_ticks is the separate risk-horizon input required by decision; it is
  NOT substituted for timestamped position confirmations.
* risk_stop: explicit bool; True means REVIEW, never forced sale or liquidation.
* last_run_at: None for the first check, otherwise Unix integer time of the last
  planner run. Caller must durably update this after EVERY call, even HOLD/REVIEW,
  serialize invocations and prevent replay. This pure function cannot enforce a
  scheduler or durable throttle. Eligibility requires 3600 seconds between runs,
  and max(3600, policy.cooldown_seconds) since opening/last position action.
* positions: salt -> {opened_at, last_action_at, observations, claim_evidence?}.
  opened_at must match current position; last_action_at includes opening, every
  recenter AND claim, never a future time. observations is a chronological list
  of {block: int, block_hash: bytes32 hex, timestamp: Unix int, tick: int}, sampled
  for THIS salt/pool/range generation. Blocks/hashes are unique, strictly ordered;
  consecutive samples are 60..3600 seconds apart. Nonempty lists end at the exact
  current snapshot tick, block/hash/time. Empty means no outside evidence.
  Re-entry [lower, upper) or observations at/before last_action_at reset the count.
  At least max(2, policy.outside_confirmations) consecutive outside samples are
  required. Historical headers/ticks and missed re-entries are NOT authenticated;
  caller must discard reorged history and reset on any position mutation.
* Optional claim_evidence: {block, block_hash, salt, verified: True,
  source: 'pinned_claim_proceeds', fees_raw_lower: (int, int),
  total_cost_upper_usd: positive finite Decimal}. Raw lower bounds must be NET
  amounts actually creditable to the manager after protocol fees, independently
  established at this block for this caller's claimFees(salt), not feeGrowth,
  lifetime earnings, APR or valuation's unknown fees. Cost is an independently
  established ALL-IN upper bound (L2, L1 data, operator fees and execution loss).
  This is caller-attested evidence, NOT cryptographic proof or a value established
  here. Without it CLAIM is impossible. USD proof is conditional on these bounds
  and current usable oracle marks, not a future price/fee guarantee.

Outputs: HOLD/REVIEW have calldata/call=None. RECENTER/CLAIM include zero-value
maintenance.build_call calldata, pinned integer block/hash, eth_usd Decimal,
principal=0 (no NEW external principal; not zero reused LP capital), requirements
in expected_postconditions and execution_authorized=False. Recenter uses no swaps,
no unknown fees, burn-floor released principal plus free balances, and mint-ceiling
requirements. It requests a centered economic candidate from decision; unavailable
candidates report inventory infeasibility and a separate directional fit. A
one-sided directional band is OFF market: it may fit inventory but cannot restore
active earning liquidity or establish profitability; no directional calldata.

Exact execution limitations: no checkOp of a new range, permission/deployment
verification, eth_call, gas quote, news fetching, signing, journal or post-state.
In particular the recenter ABI has only minLiquidity, not an amount ceiling or
reserve floor. Expected caps/reserve and unchanged-position requirements are NOT
proved by the encoded call; unknown contract balance/fee reuse may violate them.
They require a separate stateful simulation and reconciliation before any approval.
The optional token-capped move path additionally remains unsigned-only until an
inclusion envelope is proved; simulation does not establish that guarantee.
Recenter yield is a forecast, not proof; conversion stress is decision's fixed-price
bound, not an IL/drawdown guarantee. No operator-wallet reserve is measured. Valid
inputs produce int block; malformed envelopes return REVIEW with known header
fields or None, eth_usd may be None. Decimals intentionally are not JSON encoded.
"""

from copy import deepcopy
from dataclasses import replace
from decimal import Context, Decimal, InvalidOperation, localcontext

import decision
import inventory
import maintenance
import valuation


def _position(row):
    fields = {k: row[k] for k in maintenance.Position.__dataclass_fields__}
    fields["liquidity"] = int(fields["liquidity"])
    return maintenance.Position(**fields)


def _context(manager, operator, inv):
    return maintenance.Context(
        manager,
        operator,
        inventory.IMPLEMENTATION,
        8453,
        inv["block"],
        inv["block_hash"],
    )


def _check(manager, operator, now, h):
    v, inv = h["valuation"], h["inventory"]
    if type(now) is not int or now < 0:
        raise ValueError("invalid_clock")
    if (
        h["manager"] != manager
        or h["operator"] != operator
        or inv["status"] != "complete"
        or any(inv[k] != v[k] for k in ("chain_id", "block", "block_hash"))
    ):
        raise ValueError("snapshot_identity_mismatch")
    if (
        type(v["block"]) is not int
        or v["block"] <= 0
        or type(v["block_timestamp"]) is not int
        or v["block_timestamp"] < 0
    ):
        raise ValueError("invalid_header")
    maintenance._hex(v["block_hash"], 32)
    if int(v["block_hash"], 16) == 0:
        raise ValueError("zero_block_hash")
    if type(h["risk_stop"]) is not bool:
        raise ValueError("invalid_risk_stop")
    last = h["last_run_at"]
    if last is not None and (type(last) is not int or not 0 <= last <= now):
        raise ValueError("invalid_last_run")
    context = _context(manager, operator, inv)
    pools = {p.pool_id: p for p in h["pools"]}
    valued = {r["salt"]: r for r in v["positions"]}
    for row in inv["positions"]:
        position = _position(row)
        maintenance.build_claim_fees(context, position, salt=row["salt"])
        words = maintenance._position_words(position)[:5]
        pid = "0x" + inventory.oc.digest(b"".join(n.to_bytes(32, "big") for n in words))
        if pid != row["pool_id"]:
            raise ValueError("pool_key_mismatch")
        p = pools[row["pool_id"]]
        old = valued[row["salt"]]
        if (
            row["current_tick"] != p.tick
            or row["tick_spacing"] != p.tick_spacing
            or row["opened_at"] > v["block_timestamp"]
            or [row["currency0"], row["currency1"]]
            != [valuation.TOKENS[p.token0], valuation.TOKENS[p.token1]]
            or old["symbols"] != [p.token0, p.token1]
            or int(old["sqrt_price_x96"]) != p.sqrt_price_x96
            or tuple(map(int, old["principal_raw"]))
            != valuation.principal_amounts(
                int(row["liquidity"]),
                row["tick_lower"],
                row["tick_upper"],
                p.sqrt_price_x96,
            )
        ):
            raise ValueError("position_geometry_mismatch")


def _observations(h, now):
    observations = []
    v = h["valuation"]
    for row in h["inventory"]["positions"]:
        e = h["positions"][row["salt"]]
        if e["opened_at"] != row["opened_at"]:
            raise ValueError("position_history_mismatch")
        last = e["last_action_at"]
        if type(last) is not int or not row["opened_at"] <= last <= now:
            raise ValueError("invalid_action_time")
        outside, previous = 0, None
        hashes = set()
        for s in e["observations"]:
            maintenance._hex(s["block_hash"], 32)
            if (
                any(type(s[k]) is not int for k in ("block", "timestamp", "tick"))
                or not 0 < s["block"] <= v["block"]
                or not 0 <= s["timestamp"] <= v["block_timestamp"]
                or not -887272 <= s["tick"] <= 887272
                or s["block_hash"] in hashes
                or (
                    previous
                    and (
                        s["block"] <= previous["block"]
                        or not 60 <= s["timestamp"] - previous["timestamp"] <= 3600
                    )
                )
            ):
                raise ValueError("invalid_observation_sequence")
            hashes.add(s["block_hash"])
            if (
                s["timestamp"] <= last
                or row["tick_lower"] <= s["tick"] < row["tick_upper"]
            ):
                outside = 0
            else:
                outside += 1
            previous = s
        if previous is not None and any(
            previous[k] != value
            for k, value in (
                ("block", v["block"]),
                ("block_hash", v["block_hash"]),
                ("timestamp", v["block_timestamp"]),
                ("tick", row["current_tick"]),
            )
        ):
            raise ValueError("observation_tip_mismatch")
        observations.append(decision.Observation(row["salt"], outside, last, None))
    # Admission may restrict WHICH valid action is compared, never its safety
    # inputs. All positions remain in inventory/valuation for portfolio controls.
    option = h.get("_service_option")
    if option is not None:
        action, salt = option
        if action not in {"CLAIM", "RECENTER", "TOPUP"} or salt not in h["positions"]:
            raise ValueError("invalid_service_option")
        observations = [o for o in observations if o.salt == salt]
        if action == "CLAIM":
            observations = [replace(o, outside_samples=0) for o in observations]
    return observations


def options(manager, operator, *, now, history, read=None, head=None, diagnostics=None) -> list:
    """All independently proposed CLAIM/RECENTER alternatives, never authority.

    CLAIM and no-swap RECENTER remain alternatives. With an explicit pinned
    reader, three USDC-funded swap sizes per position are also compared.
    No range/policy widening or synthetic fee proceeds. The
    _service_option history binding is also passed to independent admission: it
    removes action priority only, retaining the complete portfolio and controls.
    Invalid/shared unsafe evidence produces no executable candidates.
    """
    candidates = []
    for salt in sorted(history.get("positions", {})):
        for action in ("RECENTER", "CLAIM"):
            scoped = deepcopy(history)
            scoped["_service_option"] = (action, salt)
            candidate = prepare(manager, operator, now=now, history=scoped)
            if candidate["action"] == action:
                candidates.append(candidate)
    if read is not None and head is not None:
        from decimal import Decimal as D

        import rebalance
        import recenter_swap
        from functools import wraps
        from types import SimpleNamespace

        # All sizes share one immutable planning pin. Repeating its pool/quote/
        # oracle reads for each target consumed the admission window. Keep only
        # successful results inside this options call; independent admission and
        # refresh still use their own reader and perform all reads again.
        scoped_read = SimpleNamespace(**vars(read))
        def memoized(function):
            cache = {}
            @wraps(function)
            def call(*args, **kwargs):
                key = repr((args, kwargs))
                if key not in cache:
                    cache[key] = deepcopy(function(*args, **kwargs))
                return deepcopy(cache[key])
            return call
        for name in ('_pools', '_state', '_quote', '_view'):
            function = getattr(read, name, None)
            if callable(function):
                setattr(scoped_read, name, memoized(function))
        read = scoped_read
        import topup

        additions, reasons = topup.options(manager, operator, now=now, history=history, read=read, head=head)
        candidates.extend(additions)
        if diagnostics is not None:
            diagnostics.extend(reasons)

        value = history['valuation']
        total = min(rebalance.TOTAL_CAP, D(value['principal_usd']))
        seen = {p['calldata'] for p in candidates}
        for salt in sorted(history.get('positions', {})):
            goals = set()
            for weight in (D('.2'), D('.5'), D('.7'), D('.8')):
                target = rebalance.targets(dict(zip(rebalance.PAIRS, (weight, 1-weight))), total)
                goals.update(rebalance.sizes(value, salt, target))
            for goal in sorted(goals):
                amounts = (recenter_swap.SIZES if len(value['positions']) == 2
                           else recenter_swap.SIZES[:3])
                for amount in amounts:
                    try:
                        candidate = recenter_swap.prepare(
                            manager, operator, now=now, history=history,
                            salt=salt, amount=amount, read=read, head=head,
                            target_usd=goal,
                        )
                        if candidate['calldata'] not in seen:
                            candidates.append(candidate)
                            seen.add(candidate['calldata'])
                    except (ValueError, KeyError, TypeError, ArithmeticError, StopIteration, AttributeError, OSError):
                        # Option-local quote/funding failure grants no authority.
                        continue
    return candidates


def second_salt(db, rows, manager, operator):
    """Use confirmed OPEN lineage, not array order or mutable opened_at."""
    if len(rows) != 2:
        return None
    import json

    current = {row["salt"]: row["pool_id"] for row in rows}
    matches = []
    for (payload,) in db.execute(
        "SELECT i.payload FROM controller_intents i JOIN orders o ON i.digest=o.digest "
        "WHERE i.stage='settled' AND o.confirmed IS NOT NULL AND o.success=1 AND o.principal>0"
    ):
        m = json.loads(payload).get("mandate", {})
        if (
            m.get("action") != "OPEN"
            or m.get("manager") != manager
            or m.get("operator") != operator
            or len(m.get("prior_positions", ())) != 1
        ):
            continue
        first = m["prior_positions"][0]
        second = m["approved_leg"]
        if len(current) == 2 and current == {
            r["salt"]: r["pool_id"] for r in (first, second)
        }:
            matches.append(second["salt"])
    return matches[0] if len(matches) == 1 else None


def service_policy(history, policy):
    # Use the confirmed entry even after a range change under the same salt.
    second = history.get("_second_salt")
    if (
        second
        and history.get("_service_option") == ("RECENTER", second)
        and policy.min_position_usd == Decimal(5)
    ):
        salts = {p["salt"] for p in history["inventory"]["positions"]}
        if len(salts) == 2 and second in salts:
            return replace(policy, min_position_usd=Decimal(3))
    return policy


def _inventory_fit(band, pool, policy, balances, prices, cap):
    if band is None or not -887272 <= band[0] < band[1] <= 887272:
        return None
    low, high = 0, 2**128 - 1
    dollars = [
        prices[s] / 10 ** decision.DECIMALS[s] for s in (pool.token0, pool.token1)
    ]
    while low < high:
        mid = (low + high + 1) // 2
        amounts = decision._amounts(mid, *band, pool.sqrt_price_x96)
        if (
            all(a <= b for a, b in zip(amounts, balances))
            and sum(a * p for a, p in zip(amounts, dollars)) <= cap
        ):
            low = mid
        else:
            high = mid - 1
    amounts = decision._amounts(low, *band, pool.sqrt_price_x96)
    value = sum(a * p for a, p in zip(amounts, dollars))
    if not low or value < policy.min_position_usd:
        return None
    return {
        "tick_lower": band[0],
        "tick_upper": band[1],
        "liquidity": low,
        "amounts_raw": amounts,
        "principal_usd": value,
    }


def _infeasibility(h, policy, observations, now, reserve):
    diagnostics = {}
    pools = {p.pool_id: p for p in h["pools"]}
    valued = {r["salt"]: r for r in h["valuation"]["positions"]}
    obs = {o.salt: o for o in observations}
    assets = h["valuation"]["assets"]
    prices = {s: Decimal(a["price_usd"]) for s, a in assets.items()}
    option = h.get("_service_option")
    for row in h["inventory"]["positions"]:
        # Only diagnostics follow the observation scope; shared checks use both LPs.
        if option is not None and row["salt"] != option[1]:
            continue
        o, p, old = obs[row["salt"]], pools[row["pool_id"]], valued[row["salt"]]
        if (
            row["tick_lower"] <= p.tick < row["tick_upper"]
            or o.outside_samples < policy.outside_confirmations
            or now - max(o.last_action_at, row["opened_at"]) < policy.cooldown_seconds
        ):
            continue
        symbols = (p.token0, p.token1)
        balances = [
            int(assets[s]["free_raw"]) + int(raw)
            for s, raw in zip(symbols, old["principal_raw"])
        ]
        stable = symbols.index("USDC")
        needed_reserve = int(
            (reserve * 10**6).to_integral_value(rounding="ROUND_CEILING")
        )
        reserve_ok = balances[stable] >= needed_reserve
        balances[stable] = max(0, balances[stable] - needed_reserve)
        cap = min(
            Decimal(old["principal_usd"]),
            policy.max_position_usd,
            p.depth_usd * policy.max_depth_fraction,
        )
        centered = _inventory_fit(
            decision._band(p, policy), p, policy, balances, prices, cap
        )
        directional = None
        step = p.tick_spacing
        width = ((2 * policy.min_half_width_ticks + step - 1) // step) * step
        for index in (0, 1):
            if not balances[index]:
                continue
            edge = (p.tick // step + 1) * step if index == 0 else p.tick // step * step
            band = (edge, edge + width) if index == 0 else (edge - width, edge)
            fit = _inventory_fit(band, p, policy, balances, prices, cap)
            if fit and reserve_ok:
                directional = dict(fit, side="currency" + str(index))
                break
        diagnostics[row["salt"]] = {
            "centered_inventory_feasible": bool(centered and reserve_ok),
            "directional_can_solve_inventory_only": directional is not None,
            "directional_restores_active_liquidity": False,
            "directional_solves_economics": False,
            "directional": directional,
            "limitation": "Inventory geometry only; off-market LP earns no fees until price enters. "
            "No checkOp, stress-risk or profitability approval for directional ranges.",
        }
    return diagnostics


def _fee_evidence(h):
    v = h["valuation"]
    evidence = {}
    for row in h["inventory"]["positions"]:
        e = h["positions"][row["salt"]].get("claim_evidence")
        if e is None:
            continue
        if (
            e["verified"] is not True
            or e["source"] != "pinned_claim_proceeds"
            or e["block"] != v["block"]
            or e["block_hash"] != v["block_hash"]
            or e["salt"] != row["salt"]
            or len(e["fees_raw_lower"]) != 2
            or any(
                type(n) is not int or not 0 <= n < 2**256 for n in e["fees_raw_lower"]
            )
        ):
            raise ValueError("unproven_claim_proceeds")
        cost = decision._decimal(e["total_cost_upper_usd"], positive=True)
        symbols = next(r["symbols"] for r in v["positions"] if r["salt"] == row["salt"])
        lower = sum(
            Decimal(n)
            * Decimal(v["assets"][s]["price_usd"])
            / 10 ** decision.DECIMALS[s]
            for n, s in zip(e["fees_raw_lower"], symbols)
        )
        evidence[row["salt"]] = (lower, cost)
    return evidence


def _claim_decision(h, policy, observations, now, fees):
    enriched = [
        replace(o, claimable_fees_usd=fees[o.salt][0], claim_cost_usd=fees[o.salt][1])
        if o.salt in fees
        else o
        for o in observations
    ]
    return decision.decide(
        h["valuation"],
        h["inventory"],
        h["pools"],
        now=now,
        policy=policy,
        maintenance=enriched,
    )


def prepare(manager, operator, *, now, history) -> dict:
    """Return a proposal only. Invalid evidence returns REVIEW, never calldata."""
    v = history.get("valuation") if isinstance(history, dict) else None
    if not isinstance(v, dict):
        v = {}
    result = {
        "action": "REVIEW",
        "reason": "invalid_history",
        "block": v.get("block"),
        "block_hash": v.get("block_hash"),
        "calldata": None,
        "call": None,
        "principal": 0,
        "expected_postconditions": {},
        "eth_usd": None,
        "execution_authorized": False,
        "postconditions_verified": False,
        "limitations": [
            "Trusted caller snapshots, history and fee bounds; no independent RPC/proof verification.",
            "Recenter economics are forecasts, principal excludes unknown fees and burn losses.",
            "No checkOp, permission check, eth_call, post-state, gas quote or operator reserve check.",
            (
                "ABI constrains minimum liquidity only, not reserve or maximum principal; "
                "all expected postconditions require separate stateful verification before execution."
            ),
            "No signing, transactions, scheduling, persistence or execution approval.",
        ],
    }
    try:
        with localcontext(Context(prec=200)):
            return _prepare(manager, operator, now, history, result)
    except (KeyError, ValueError, TypeError, AttributeError, InvalidOperation) as exc:
        result.update(
            action="REVIEW",
            reason="invalid_evidence:" + str(exc),
            calldata=None,
            call=None,
            expected_postconditions={},
        )
        return result


def _prepare(manager, operator, now, history, result):
    v, inv = history["valuation"], history["inventory"]
    _check(manager, operator, now, history)
    if v["assets"]["ETH"]["oracle"]["usable"] is not True:
        raise ValueError("unusable gas price")
    result["eth_usd"] = decision._decimal(
        Decimal(v["assets"]["ETH"]["price_usd"]), positive=True
    )
    if history["risk_stop"]:
        result.update(action="REVIEW", reason="risk_stop")
        return result
    policy = replace(
        service_policy(history, history["policy"]),
        cooldown_seconds=max(3600, history["policy"].cooldown_seconds),
        outside_confirmations=max(2, history["policy"].outside_confirmations),
    )
    observations = _observations(history, now)
    fees = _fee_evidence(history)
    proposal = decision.decide(
        v, inv, history["pools"], now=now, policy=policy, maintenance=observations
    )
    if proposal["reason"] == "existing_positions" and fees:
        claim = _claim_decision(history, policy, observations, now, fees)
        if claim["action"] == "CLAIM":
            proposal = claim
    result.update(action=proposal["action"], reason=proposal["reason"])
    # A mark is not a new investment. RECENTER caps the replacement principal.
    if proposal["action"] == "REVIEW":
        return result
    if history["last_run_at"] is not None and now - history["last_run_at"] < 3600:
        result.update(action="HOLD", reason="hourly_gate")
        return result
    if not inv["positions"]:
        result.update(action="HOLD", reason="no_positions")
        return result
    if proposal["action"] not in ("RECENTER", "CLAIM"):
        if proposal["reason"] == "existing_positions":
            diagnostics = _infeasibility(
                history, policy, observations, now, proposal["reserve_usdc"]
            )
            if diagnostics:
                result.update(
                    action="REVIEW",
                    reason="no_swap_recenter_infeasible",
                    infeasibility=diagnostics,
                )
        return result
    row = next(r for r in inv["positions"] if r["salt"] == proposal["salt"])
    result.update(
        salt=row["salt"],
        pool_id=row["pool_id"],
        expected_net_usd=proposal["expected_net_usd"],
    )
    position = _position(row)
    context = _context(manager, operator, inv)
    if proposal["action"] == "CLAIM":
        plan = maintenance.build_claim_fees(context, position, salt=row["salt"])
        call = maintenance.build_call(plan)
        evidence = history["positions"][row["salt"]]["claim_evidence"]
        result.update(
            call=call,
            calldata=call["data"],
            expected_postconditions={
                "salt": row["salt"],
                "position_count": inv["open_position_count"],
                "positions_unchanged": True,
                "fees_raw_lower": tuple(evidence["fees_raw_lower"]),
                "total_cost_upper_usd": evidence["total_cost_upper_usd"],
            },
        )
        return result
    plan = maintenance.build_recenter(
        context,
        position,
        salt=row["salt"],
        new_tick_lower=proposal["tick_lower"],
        new_tick_upper=proposal["tick_upper"],
        zero_for_one=False,
        swap_amount_in=0,
        swap_price_limit=0,
        min_amount_out=0,
        min_liquidity=proposal["liquidity"],
    )
    call = maintenance.build_call(plan)
    result.update(
        call=call,
        calldata=call["data"],
        expected_postconditions={
            "salt": row["salt"],
            "position_count": inv["open_position_count"],
            "tick_lower": proposal["tick_lower"],
            "tick_upper": proposal["tick_upper"],
            "min_liquidity": proposal["liquidity"],
            "swap_amount_in": 0,
            "other_positions_unchanged": True,
            "max_position_principal_usd": min(
                policy.max_position_usd,
                next(
                    Decimal(r["principal_usd"])
                    for r in v["positions"]
                    if r["salt"] == row["salt"]
                ),
            ),
            "min_free_usdc_raw": int(
                (proposal["reserve_usdc"] * 10**6).to_integral_value(
                    rounding="ROUND_CEILING"
                )
            ),
        },
    )
    return result
