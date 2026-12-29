"""One servicing admission under controller's existing lock and order journal."""

from copy import deepcopy
from decimal import Decimal as D

import dispatch
import fee_budget
import limits
import portfolio
import service_mandate
import servicing


def _diagnosed(result, h):
    import topup

    rows = topup.public_diagnostics(h.get('topup_diagnostics', []))
    return dict(result, topup_diagnostics=rows) if rows else result


def history(db, observation, manager, operator):
    """Only reconciled action journal and canonical observations feed timing."""
    h = {k: deepcopy(observation[k]) for k in ("inventory", "valuation", "positions")}
    h.update(manager=manager, operator=operator)
    h["_second_salt"] = servicing.second_salt(
        db, h["inventory"]["positions"], manager, operator
    )
    last = db.execute("SELECT max(created) FROM controller_service_runs").fetchone()[0]
    h["last_run_at"] = last
    actions = db.execute("SELECT confirmed FROM orders WHERE success=1").fetchall()
    # Conservative account-wide action cooldown includes OPEN, CLAIM and RECENTER.
    for p in h["positions"].values():
        p["last_action_at"] = max(
            [p["opened_at"], *[r[0] for r in actions if r[0] is not None]]
        )
        p["observations"] = [
            s for s in p["observations"] if s["timestamp"] > p["last_action_at"]
        ]
    return h


def candidates(manager, operator, *, now, history, read=None, head=None):
    """Return the complete offline service candidate list; no check/AI/execution."""
    return servicing.options(manager, operator, now=now, history=history, read=read, head=head,
                             diagnostics=history.get('topup_diagnostics'))


def _validated(candidate, check, manager, operator, now, h, safe, clock):
    import controller

    scoped = deepcopy(h)
    scoped["_service_option"] = (
        candidate["action"],
        candidate["expected_postconditions"]["salt"],
    )
    checked_now = controller._time(clock)
    if checked_now < now:
        raise ValueError("service clock moved backwards")
    m = deepcopy(
        check(
            deepcopy(candidate),
            manager=manager,
            operator=operator,
            now=checked_now,
            history=scoped,
        )
    )
    controller._fresh(m, controller._time(clock))
    for key, wanted in {
        "chain_id": 8453,
        "manager": manager,
        "operator": operator,
        "action": candidate["action"],
        "block_hash": safe["hash"],
        "calldata": candidate["calldata"],
    }.items():
        if type(m.get(key)) is not type(wanted) or m[key] != wanted:
            raise ValueError("service mandate mismatch")
    if candidate.get('action')=='TOPUP':
        plan=service_mandate.decode(candidate,scoped['inventory'],manager,operator)
        if plan.leg!=m['approved_leg'] or list(plan.words)!=m['expected_service']['topup_words']:
            raise ValueError('topup parameters not bound')
    import capped_recenter

    if capped_recenter.is_call(candidate['calldata']):
        plan = service_mandate.decode(candidate, scoped['inventory'], manager, operator)
        if list(plan.params) != m['expected_service']['swap_params']:
            raise ValueError('service parameters not bound')
    return m


def _same(left, right):
    """Exact typed binding, including nested postconditions and principal=0."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(
            _same(left[k], right[k]) for k in left
        )
    if isinstance(left, (list, tuple)):
        return len(left) == len(right) and all(_same(a, b) for a, b in zip(left, right))
    return left == right


def add_claim_risk(value, row, raw):
    """Advisory stress delta for collecting the incumbent LP, not a reservation."""
    import valuation

    symbols = value["positions"][0]["symbols"]
    if (tuple(symbols) not in (("ETH", "USDC"), ("USDC", "cbBTC"))
            or (row["currency0"], row["currency1"]) != tuple(valuation.TOKENS[s] for s in symbols)):
        return
    i = symbols.index("ETH") if "ETH" in symbols else symbols.index("cbBTC")
    asset = symbols[i]
    price = D(value["assets"][asset]["price_usd"])
    if price.is_finite() and price > 0:
        value["claim_risk_usd"] = str(D(raw[i]) * price / 10**valuation.DECIMALS[asset])


def _vote_value(h):
    """Simulated proceeds before gas, not income or part of principal."""
    value = deepcopy(h["valuation"])
    try:
        rows = h["inventory"]["positions"]
        by_salt = {row["salt"]: row["pool_id"] for row in rows}
        priced = value["positions"]
        if (
            not rows
            or len(by_salt) != len(rows)
            or len(rows) != len(priced)
            or by_salt != {row["salt"]: row["pool_id"] for row in priced}
            or any(len(row["symbols"]) != 2 for row in priced)
        ):
            return value
        if (type(value.get("block")) is int and value.get("block_hash")
                and all(h["inventory"].get(k) == value[k] for k in ("block", "block_hash"))):
            keyed = {r["salt"]: r for r in rows}
            for pos in priced:
                row = keyed[pos["salt"]]
                lo, hi = row.get("tick_lower"), row.get("tick_upper")
                if type(lo) is int and type(hi) is int and -887272 <= lo < hi <= 887272:
                    pos.update(tick_lower=lo, tick_upper=hi)
        if value.get("fees", {}).get("usd") is not None:
            return value
        fees = servicing._fee_evidence(h)
        if fees.keys() == by_salt.keys():
            estimate = sum(amount for amount, _ in fees.values())
            if estimate.is_finite() and estimate >= 0:
                value["claim_sim_usd"] = str(estimate)
                if len(rows) == 1:
                    row = rows[0]
                    raw = h["positions"][row["salt"]]["claim_evidence"]["fees_raw_lower"]
                    add_claim_risk(value, row, raw)
    except (KeyError, TypeError, ArithmeticError, ValueError, StopIteration):
        # Incomplete optional context never changes independent admission.
        return value
    return value


def admit(
    path,
    db,
    observation,
    manager,
    operator,
    *,
    check,
    provider,
    sign,
    post,
    rpc,
    clock,
    advisor=None,
    risk_source=None,
    select=None,
    capital=None,
):
    """Admit one bound service option under the caller's lock.

    select(candidates, value, pools, mandates) runs once after independent checks;
    mandates is an aligned LIST. It receives copies and returns an unchanged
    offered candidate (or None -> ai_hold). Empty validated lists still invoke it.
    No advisor/permit call follows a selector. Early service_not_due/cooldown and
    unresolved journals return before selection; invalid shared evidence raises.
    OPEN alternatives belong to the controller, not service execution.
    """
    import controller

    now = controller._time(clock)
    with db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS controller_service_runs "
            "(id INTEGER PRIMARY KEY, created INTEGER NOT NULL, block_hash TEXT NOT NULL) STRICT"
        )
    if observation.get("inventory") is None or not observation["positions"]:
        return {"status": "HOLD", "reason": "service_not_due"}
    if observation["decision"]["reason"] in {
        "duplicate_safe_block",
        "canonical_history_reset",
    }:
        return {"status": "HOLD", "reason": "service_not_due"}
    if db.execute(
        "SELECT 1 FROM orders WHERE confirmed IS NULL OR success!=1 OR paid>ceiling"
    ).fetchone():
        return {"status": "REVIEW", "reason": "unresolved_or_failed_journal"}
    h = history(db, observation, manager, operator)
    # Both slots occupied: a bound observation alone can rule out servicing.
    # Never use this snapshot to authorize a plan or to replace fresh evidence.
    inv, value = h["inventory"], h["valuation"]
    if len(inv["positions"]) == 2 and all(
        item["block"] == observation["block"]
        and item["block_hash"] == observation["block_hash"]
        for item in (inv, value)
    ):
        portfolio.bind(deepcopy(value), inv)
    last = h["last_run_at"]
    if last is not None and (now < last or now - last < 3600):
        return {"status": "HOLD", "reason": "action_cooldown"}
    recent = db.execute("SELECT max(created) FROM controller_intents").fetchone()[0]
    if recent is not None and now - recent < 3600:
        return {"status": "HOLD", "reason": "action_cooldown"}
    # A failed/missing provider or HOLD decision is a planner attempt too. Persist
    # before doing it: process death cannot cause a rapid replan on restart.
    with db:
        db.execute(
            "INSERT INTO controller_service_runs(created,block_hash) VALUES(?,?)",
            (now, observation["block_hash"]),
        )
    safe = fee_budget.header(rpc, hex(observation["block"]))
    if safe["hash"] != observation["block_hash"]:
        raise ValueError("service snapshot reorg")
    from service_capital import Capital

    # The controller may prewarm origin before acquiring its admission safe pin.
    # Sharing is local to this exact journal/identity; never an injected permit.
    if capital is None:
        capital = Capital(db, manager, operator, rpc=rpc)
    if (type(capital) is not Capital or capital.db is not db
            or (capital.manager, capital.operator) != (manager, operator)):
        raise ValueError('capital identity mismatch')

    def initial_provider(**kwargs):
        supplied = provider(**kwargs)
        # A global stop takes precedence even over incomplete service evidence.
        if isinstance(supplied, dict) and supplied.get("risk_stop") is True:
            raise ValueError("portfolio risk veto")
        return supplied

    try:
        e = service_mandate.evidence(initial_provider, manager, operator, safe, now)
    except ValueError as exc:
        # Only initial local evidence unavailability may leave validated OPENs
        # eligible. Shared chain/journal/risk failures and later gates propagate.
        if str(exc) not in {
            "service evidence identity incomplete",
            "service evidence expired",
        }:
            raise
        return {"status": "HOLD", "reason": "service_evidence_unavailable"}
    h.update(pools=e["pools"], policy=e["policy"], risk_stop=e["risk_stop"])
    h['topup_diagnostics'] = deepcopy(e.get('topup_diagnostics', []))
    try:
        h['_topup_controlled_usdc_raw'] = capital.load()['origin']['controlled_usdc_raw']
    except ValueError:
        # Failure does not create capital and cannot veto independent CLAIMs.
        h['_topup_controlled_usdc_raw'] = None
    for position in h["positions"].values():
        position.pop("claim_evidence", None)
    for salt, claim in e["claims"].items():
        h["positions"][salt]["claim_evidence"] = deepcopy(claim)
    if select is None:
        candidate = servicing.prepare(manager, operator, now=now, history=h)
        if candidate["action"] not in {"CLAIM", "RECENTER"}:
            return {
                "status": "HOLD" if candidate["action"] == "HOLD" else "REVIEW",
                "reason": "service_not_due",
            }
        m = _validated(candidate, check, manager, operator, now, h, safe, clock)
        report = deepcopy(getattr(risk_source, "report", None))
    else:
        offered, mandates, contexts = [], [], []
        refusals = set()
        # The real pinned reader builds capped alternatives. A confirmed raw
        # capital baseline is checked before any such option reaches selection.
        planned = candidates(manager, operator, now=now, history=h,
                             read=controller._planner(rpc), head=safe)
        for candidate in planned:
            try:
                m = _validated(candidate, check, manager, operator, now, h, safe, clock)
                capital.check(candidate, m, h['valuation'])
            except ValueError as exc:
                codes = {'confirmed capital required': 'capital_unconfirmed',
                         'controlled capital snapshot changed': 'capital_changed',
                         'capital origin predecessor mismatch': 'capital_changed',
                         'confirmed capital ceiling': 'capital_limit'}
                if str(exc) in codes:
                    refusals.add(codes[str(exc)])
                if candidate.get('action') == 'TOPUP':
                    import topup

                    reason = str(exc) if str(exc) in topup.DIAGNOSTICS else 'topup_option_evidence_unavailable'
                    salt = candidate['expected_postconditions']['salt']
                    priced = next(r for r in h['valuation']['positions'] if r['salt'] == salt)
                    h['topup_diagnostics'].append({'action': 'TOPUP', 'pair': '/'.join(priced['symbols']),
                                                   'reason': reason})
                # A failed independent admission removes this option, never
                # authorizes it or prevents checking the other pair/action.
                continue
            offered.append(candidate)
            mandates.append(m)
            contexts.append(
                dict(m, _ai_report=deepcopy(getattr(risk_source, "report", None)))
            )
        selected = select(
            deepcopy(offered),
            _vote_value(h),
            deepcopy(h["pools"]),
            deepcopy(contexts),
        )
        if selected is None:
            if not offered and refusals:
                return _diagnosed({'status': 'HOLD', 'reason': 'service_rejected',
                                   'check_failed': sorted(refusals)}, h)
            # The controller may still have independently admitted OPENs.
            if not offered and getattr(select, "empty_menu", False) is True:
                reason = "service_rejected" if planned else "service_no_candidates"
                return _diagnosed({"status": "HOLD", "reason": reason}, h)
            local = getattr(select, "refusal_reason", None)
            if local in ("ai_window_expired", "ai_sources_stale", "ai_clock_invalid"):
                return _diagnosed({"status": "HOLD", "reason": local}, h)
            return _diagnosed({"status": "HOLD", "reason": "ai_hold"}, h)
        matches = [i for i, c in enumerate(offered) if _same(c, selected)]
        if len(matches) != 1:
            raise ValueError("selected service option is not bound to admission")
        index = matches[0]
        candidate, m = offered[index], mandates[index]
        controller._fresh(m, controller._time(clock))
    planner = controller._planner(rpc)
    planner.service_evidence = provider
    planner.capital = capital
    planner.capital.check(candidate, m, h['valuation'])
    latest = controller._latest(rpc, clock)
    spent, used, seq = db.execute(
        "SELECT coalesce(sum(paid),0),coalesce(sum(principal),0),count(*) FROM orders"
    ).fetchone()
    if used > limits.CAPITAL:
        raise ValueError("principal budget exhausted")
    controller._nonce(rpc, operator, seq)
    quote = fee_budget.estimate(
        {"from": operator, "to": manager, "data": candidate["calldata"]},
        safe["number"],
        D(h["valuation"]["assets"]["ETH"]["price_usd"]),
        rpc=rpc,
        spent_wei=spent,
    )
    fees = dispatch.cap(quote, fee_budget.quantity(latest["baseFeePerGas"]))
    if spent + fees.wei > limits.GAS or service_mandate.execution_cost(
        m, h["valuation"], D(fees.wei) * D(quote["eth_usd"]) * D("1.02") / 10**18
    ) > D(m["total_cost_upper_usd"]):
        raise ValueError("service economic or cumulative cost exceeded")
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
    if advisor is not None and select is None:
        from ai_choice import permit

        if not permit(
            db,
            candidate,
            h["valuation"],
            m,
            advisor,
            clock,
            pools=h["pools"],
            report=report,
        ):
            return _diagnosed({"status": "HOLD", "reason": "ai_hold"}, h)
    # Keep original authority separate from the final gate's refreshed outcome.
    planner.capped_original = deepcopy(m)
    planner.capped_history = deepcopy(h)
    planner.capped_check = check
    timestamp, latest = controller._gate(
        rpc,
        clock,
        m,
        safe,
        latest,
        tx,
        fees,
        operator,
        quote["unsigned_tx_size_envelope"],
        planner,
        manager,
        candidate,
        h["valuation"],
    )
    result = controller._execute(
        path,
        db,
        manager,
        operator,
        sign,
        post,
        rpc,
        clock,
        candidate,
        m,
        tx,
        fees,
        quote,
        safe,
        latest,
        planner,
        h["valuation"],
        timestamp,
    )
    return _diagnosed(result, h)
