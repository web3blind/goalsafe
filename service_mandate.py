"""Independent servicing admission. Explicit trusted economics/stateful simulator only.

The evidence provider is selected by the operator, never by a proposal/history. It
receives manager/operator/head/now and optionally calldata. It must attest fresh
identity-bound Pool/Policy economics, current NET claim proceeds, all-in cost and
(in calldata mode) a pinned stateful simulation with complete positions/balances.
Plain eth_call is NOT stateful proof. No provider/default means no service permit.
Public risk is separately checked by mandate._risk; no risk labels are invented.
"""

from copy import deepcopy
from decimal import Context, localcontext
from decimal import Decimal as D
from fractions import Fraction

import decision
import inventory
import maintenance
import portfolio
import reconciliation as rec
import servicing
import shadow
import valuation


def require(ok, message):
    if not ok:
        raise ValueError(message)


def evidence(provider, manager, operator, head, now, calldata=None):
    require(callable(provider), "servicing evidence provider required")
    e = deepcopy(
        provider(
            manager=manager,
            operator=operator,
            head=deepcopy(head),
            now=now,
            calldata=calldata,
        )
    )
    for key, wanted in {
        "chain_id": 8453,
        "manager": manager,
        "operator": operator,
        "block_hash": head["hash"],
        "complete": True,
    }.items():
        require(
            type(e.get(key)) is type(wanted) and e[key] == wanted,
            "service evidence identity incomplete",
        )
    require(
        type(e["checked_at"]) is int
        and type(e["expires_at"]) is int
        and e["checked_at"] <= now <= e["expires_at"]
        and 0 < e["expires_at"] - e["checked_at"] <= 60,
        "service evidence expired",
    )
    require(e["risk_stop"] is False, "portfolio risk veto")
    require(
        isinstance(e["policy"], decision.Policy), "explicit service policy required"
    )
    # Never allow a provider to relax the built-in portfolio policy.
    import entry

    base, policy = entry.POLICY, e["policy"]
    for name in (
        "max_position_usd",
        "max_total_lp_usd",
        "max_volatile_fraction",
        "max_depth_fraction",
        "max_spot_deviation",
        "max_operation_cost_usd",
    ):
        require(getattr(policy, name) <= getattr(base, name), "relaxed service policy")
    for name in ("max_age_seconds", "max_half_width_ticks", "horizon_days"):
        require(getattr(policy, name) <= getattr(base, name), "relaxed service horizon")
    for name in (
        "reserve_fraction",
        "reserve_move_multiplier",
        "min_position_usd",
        "min_half_width_ticks",
        "range_multiplier",
        "cost_multiple",
        "cooldown_seconds",
        "outside_confirmations",
    ):
        require(getattr(policy, name) >= getattr(base, name), "relaxed service floor")
    require(
        policy.cooldown_seconds >= 3600 and policy.outside_confirmations >= 2,
        "service cadence floor",
    )
    # Discovery's maximum is a summary, not the price of every alternative.
    # In calldata mode it bounds the selected call; outcome binds its pool too.
    cost = D(e["total_cost_upper_usd"])
    require(cost.is_finite() and 0 < cost <= D(".01"), "invalid total service cost")
    require(
        e["pools"]
        and all(
            isinstance(p.operation_cost_usd, D)
            and p.operation_cost_usd.is_finite()
            and 0 < p.operation_cost_usd <= policy.max_operation_cost_usd
            for p in e["pools"]
        ),
        "invalid operation-specific pool cost",
    )
    require(
        all(
            D(c["total_cost_upper_usd"]).is_finite()
            and 0 < D(c["total_cost_upper_usd"]) <= policy.max_operation_cost_usd
            and (
                D(c["total_cost_upper_usd"]) <= cost
                if calldata is None
                else salt != "0x" + calldata[10:74]
                or D(c["total_cost_upper_usd"]) == cost
            )
            for salt, c in e["claims"].items()
        ),
        "claim cost disagrees with all-in cost ceiling",
    )
    return e


def snapshot(rpc, read, manager, operator, head):
    pin = {"blockHash": head["hash"], "requireCanonical": True}
    require(read._permissions(manager, operator, pin), "unsafe service permissions")
    require(
        read._view(manager, "priceOracle()", pin)[0] == int(shadow.ORACLE, 16),
        "service oracle changed",
    )

    def pinned(method, params):
        if method == "eth_getBlockByNumber" and params == ["safe", False]:
            return deepcopy(head)
        if method in {"eth_call", "eth_getCode", "eth_getBalance"}:
            params = [*params[:-1], deepcopy(pin)]
        return rpc(method, params)

    inv, value = (
        inventory.collect(manager, rpc=pinned),
        valuation.collect(manager, rpc=pinned),
    )
    require(
        inv["status"] == value["status"] == "complete"
        and inv["block_hash"] == value["block_hash"] == head["hash"]
        and 1 <= inv["open_position_count"] == value["open_position_count"] <= 2,
        "complete primary portfolio required",
    )
    portfolio.bind(value, inv)
    require(
        value["sequencer"]["passes"] is True
        and all(value["assets"][s]["oracle"]["usable"] is True for s in ("ETH", "USDC"))
        and abs(D(value["assets"]["USDC"]["price_usd"]) - 1) <= D(".005"),
        "unsafe service value",
    )
    pools = read._pools(manager, pin)
    require(
        all(
            any(p["pool_id"] == row["pool_id"] for p in pools)
            for row in inv["positions"]
        ),
        "pool no longer allowed",
    )
    return inv, value


def decode(candidate, inv, manager, operator):
    # Legacy remints cannot enforce maxima; only the capped ABI enters analysis.
    data = candidate.get('calldata')
    if candidate.get('action') == 'TOPUP':
        import topup

        return topup.decode(candidate, inv, manager, operator)
    import capped_recenter

    if capped_recenter.is_call(data):
        return capped_recenter.decode(candidate, inv, manager, operator)
    require(candidate['action'] == 'CLAIM', 'unbounded legacy remint prohibited')
    require(isinstance(data, str), 'missing service calldata')
    row = next(r for r in inv["positions"] if r["salt"] == "0x" + data[10:74])
    context, position = (
        servicing._context(manager, operator, inv),
        servicing._position(row),
    )
    if candidate["action"] == "CLAIM":
        plan = maintenance.build_claim_fees(context, position, salt=row["salt"])
    else:
        require(
            candidate["action"] == "RECENTER"
            and isinstance(data, str)
            and len(data) == 522,
            "canonical recenter required",
        )
        words = [int(data[i : i + 64], 16) for i in range(10, len(data), 64)]
        require(words[3] in (0, 1) and (words[4] != 0 or words[3] == 0), "noncanonical swap direction")
        plan = maintenance.build_recenter(
            context,
            position,
            salt=row["salt"],
            new_tick_lower=inventory.narrow_signed(words[1], 24),
            new_tick_upper=inventory.narrow_signed(words[2], 24),
            zero_for_one=bool(words[3]),
            swap_amount_in=words[4],
            swap_price_limit=words[5],
            min_amount_out=words[6],
            min_liquidity=words[7],
        )
    if plan.operation == "recenter" and plan.params[3] and "expected_postconditions" in candidate:
        exp = candidate["expected_postconditions"]
        require(all(type(exp.get(k)) is int and exp[k] == n for k, n in zip(
            ("tick_lower", "tick_upper", "swap_amount_in", "min_amount_out", "min_liquidity"),
            (plan.params[0], plan.params[1], plan.params[3], plan.params[5], plan.params[6]),
        )), "swap display/ABI mismatch")
    require(
        candidate["principal"] == 0
        and type(candidate["principal"]) is int
        and maintenance.build_call(plan)["data"] == data,
        "service ABI mismatch",
    )
    return plan


def _balances(value):
    return {valuation.TOKENS[s]: int(a["free_raw"]) for s, a in value["assets"].items()}


def outcome(candidate, plan, inv, value, e, manager, operator, head, *, amounts=None):
    portfolio.bind(value, inv)
    sim = e["simulation"]
    for key, wanted in {
        "source": "pinned_stateful_simulation",
        "success": True,
        "manager": manager,
        "operator": operator,
        "block_hash": head["hash"],
        "calldata": candidate["calldata"],
    }.items():
        require(
            type(sim.get(key)) is type(wanted) and sim[key] == wanted,
            "independent stateful simulation required",
        )
    prior, current = inv["positions"], sim["positions"]
    require(
        {r["pool_id"] for r in prior} <= {p.pool_id for p in e["pools"]},
        "missing sibling pool economics",
    )
    require(len(current) == len(prior), "simulation changed position count")
    old = next(r for r in prior if r["salt"] == plan.salt)
    new = next(r for r in current if r["salt"] == plan.salt)
    rec._unchanged_positions(
        [r for r in prior if r["salt"] != plan.salt],
        [r for r in current if r["salt"] != plan.salt],
    )
    pair = (old["currency0"], old["currency1"])
    symbols = tuple(
        next(s for s, a in valuation.TOKENS.items() if a == asset) for asset in pair
    )
    priced = next(r for r in value["positions"] if r["salt"] == plan.salt)
    pool = next(p for p in e["pools"] if p.pool_id == old["pool_id"])
    decision._validate(e["policy"], e["pools"], int(head["timestamp"], 16), ())
    prices = {s: D(a["price_usd"]) for s, a in value["assets"].items()}
    require(
        decision._pool_eligible(pool, value, e["policy"], prices)
        and pool.tick == old["current_tick"]
        and pool.sqrt_price_x96 == int(priced["sqrt_price_x96"])
        and pool.tick_spacing == old["tick_spacing"]
        and pool.operation_cost_usd >= D(e["total_cost_upper_usd"]),
        "refreshed service pool veto",
    )
    require(
        all(
            new[k] == old[k]
            for k in rec.POSITION_FIELDS
            if k not in (("tick_lower", "tick_upper", "opened_at")
                         if len(plan.params) == 9 else ("tick_lower", "tick_upper"))
        ),
        "position identity changed",
    )
    balances = sim["balances"]
    require(
        set(balances) == rec.CORE_ASSETS | {rec.USDC}
        and all(type(n) is int and 0 <= n < 2**256 for n in balances.values()),
        "complete simulation asset balances required",
    )
    before = _balances(value)
    before.setdefault("0xfde4c96c8593536e31f229ea8f37b2ada2699bb2", 0)
    require(
        all(balances[a] == before[a] for a in rec.CORE_ASSETS - set(pair)),
        "unrelated asset changed",
    )
    loss = D(0)
    if candidate["action"] == "CLAIM":
        rec._unchanged_positions(prior, current)
        claim = e["claims"][old["salt"]]
        require(
            claim["verified"] is True
            and claim["source"] == "pinned_claim_proceeds"
            and claim["block_hash"] == head["hash"]
            and claim["block"] == int(head["number"], 16)
            and claim["salt"] == old["salt"],
            "claim proceeds not pinned",
        )
        lower = claim["fees_raw_lower"]
        require(
            len(lower) == 2 and all(type(n) is int and n >= 0 for n in lower),
            "invalid net fee lower bound",
        )
        proceeds = sum(
            D(n) * D(value["assets"][s]["price_usd"]) / 10 ** decision.DECIMALS[s]
            for n, s in zip(lower, symbols)
        )
        require(
            proceeds
            > D(e["total_cost_upper_usd"]) * max(D(2), e["policy"].cost_multiple),
            "uneconomic claim",
        )
        require(
            all(balances[a] - before[a] >= n for a, n in zip(pair, lower)),
            "simulation net fees too low",
        )
        if amounts is not None:
            amounts["claim_min_usd"] = str(proceeds)
    else:
        lo, hi, *_, floor = plan.params
        _forecast_bound(e, pool, (lo, hi))
        if sim["source"] == "pinned_stateful_simulation":
            require(
                rec.quantity(sim["simulated_block"]) == int(head["number"], 16) + 1,
                "recenter simulation child block mismatch",
            )
            projected_time = rec.quantity(sim["simulated_timestamp"])
            require(
                0 < projected_time - int(head["timestamp"], 16) <= 60,
                "recenter simulation child timestamp mismatch",
            )
        require(
            (new["tick_lower"], new["tick_upper"]) == (lo, hi)
            and floor <= int(new["liquidity"]) < 2**128
            and type(new["opened_at"]) is int,
            "invalid simulated recenter",
        )
        pool = next(p for p in e["pools"] if p.pool_id == old["pool_id"])
        require(
            lo < pool.tick < hi and pool.tick == old["current_tick"],
            "recenter must restore active range",
        )
        swap = plan.params[3] != 0
        mint_sqrt = pool.sqrt_price_x96
        if swap:
            import recenter_swap

            mint_sqrt, post_tick, raw, loss = recenter_swap.accounting(
                plan, old, new, before, balances, value, e["retained_fees_raw"], sim,
                price_limit=e.get("_refresh_price_limit"))
            stable = symbols.index('USDC')
            require(Fraction(plan.params[5]) * Fraction(prices[symbols[1-stable]])
                    / 10**valuation.DECIMALS[symbols[1-stable]]
                    >= Fraction(plan.params[3]) * Fraction(prices['USDC']) / 10**6 * Fraction(999,1000),
                    'fixed minOut protection')
            if len(plan.params) == 9:
                import capped_recenter

                capped_recenter.check_caps(plan, old, new, value, sim)
                original_target = bounds_target = e.get('_swap_bounds', {}).get('max_position_usd',
                    candidate.get('allocation', {}).get('target_usd'))
                require(original_target is not None, 'missing allocation target')
                capped_recenter.allocation_bounds(plan, value, bounds_target)
            bound = recenter_swap.cost_bound(plan.params[3], plan.params[5], pair,
                                             value, e["gas_cost_upper_usd"], loss)
            require(bound <= D(e["total_cost_upper_usd"])
                    and bound <= e["policy"].max_operation_cost_usd,
                    "signed minOut plus gas exceeds cost ceiling")
            spot = (D(mint_sqrt) / valuation.Q96) ** 2
            spot *= D(10) ** (decision.DECIMALS[pool.token0] - decision.DECIMALS[pool.token1])
            require(lo < post_tick < hi
                    and abs(spot / (prices[pool.token0] / prices[pool.token1]) - 1)
                    <= e["policy"].max_spot_deviation, "post-swap pool veto")
        else:
            raw = valuation.principal_amounts(int(new["liquidity"]), lo, hi, mint_sqrt)
        principal = sum(
            D(n) * D(value["assets"][s]["price_usd"]) / 10 ** decision.DECIMALS[s]
            for n, s in zip(raw, symbols)
        )
        old_value = D(priced["principal_usd"])
        bounds = e.get("_swap_bounds", {}) if swap else {}
        principal_cap = min(D(original_target), e["policy"].max_position_usd,
                            D(bounds.get("max_position_usd", 40))) if len(plan.params) == 9 else min(old_value, e["policy"].max_position_usd)
        require(
            principal <= principal_cap,
            "recenter increased principal or exceeded cap",
        )
        move = max(
            D("1.0001") ** (max(p.observed_ticks) - min(p.observed_ticks)) - 1
            for p in e["pools"]
        )
        from mandate import _reserve

        reserve_raw = int((_reserve(value, move)*10**6).to_integral_value(rounding="ROUND_CEILING"))
        require(
            balances[rec.USDC] >= max(reserve_raw, bounds.get("min_free_usdc_raw", 0)),
            "simulation breaches dynamic reserve",
        )
        if swap:
            if bounds:
                require(before == bounds["balances_before"], "swap pre-balances changed")
            if amounts is not None:
                amounts["swap_bounds"] = {
                    "mint_caps_raw": list(plan.params[6:8]) if len(plan.params) == 9 else [],
                    "max_position_usd": str(principal_cap),
                    "min_free_usdc_raw": reserve_raw,
                    "balances_before": deepcopy(before),
                    "max_total_lp_usd": str(e["policy"].max_total_lp_usd),
                }
        # With no swap, each released principal plus pre-existing balance bounds
        # the mint; unknown fees may not silently finance extra capital.
        released = valuation.principal_amounts(
            int(old["liquidity"]),
            old["tick_lower"],
            old["tick_upper"],
            pool.sqrt_price_x96,
        )
        fees = e.get("retained_fees_raw", {})
        require(
            type(fees) is dict
            and set(fees) <= set(pair)
            and all(type(n) is int and 0 <= n < 2**256 for n in fees.values()),
            "invalid retained net fees",
        )
        # Burn amounts round down; mint debits round up by at most one raw
        # unit per asset. Fees must remain free, never finance the remint.
        if not swap:
            residuals = [
                released[i] + before[a] + fees.get(a, 0) - raw[i] - balances[a]
                for i, a in enumerate(pair)
            ]
            require(
                all(0 <= n <= 1 for n in residuals)
                and all(balances[a] >= fees.get(a, 0) for a in pair),
                "unbounded fee/principal reuse",
            )
            loss = sum(
                D(residuals[i])
                * D(value["assets"][s]["price_usd"])
                / 10 ** decision.DECIMALS[s]
                for i, (a, s) in enumerate(zip(pair, symbols))
            )
        require(
            loss <= D(e["total_cost_upper_usd"]),
            "simulated burn loss exceeds cost ceiling",
        )
        require(
            principal <= pool.depth_usd * e["policy"].max_depth_fraction
            and principal * pool.fee_yield_per_day * e["policy"].horizon_days
            > D(e["total_cost_upper_usd"]) * e["policy"].cost_multiple,
            "simulated recenter fails depth/carry economics",
        )
    # Never increase the risk budget by projected fees. Include both LPs.
    post = deepcopy(value)
    post["_prior_positions"] = current
    for s, asset in post["assets"].items():
        asset["free_raw"] = str(balances[valuation.TOKENS[s]])
    if candidate["action"] == "RECENTER":
        next(r for r in post["positions"] if r["salt"] == plan.salt)["sqrt_price_x96"] = str(mint_sqrt)
    pair_before = Fraction(D(priced["principal_usd"]))
    pair_after = pair_before if candidate["action"] == "CLAIM" else Fraction(principal)
    budget_before = deepcopy(value)
    budget_before['principal_usd'] = str(min(portfolio.risk_base(value),
        D(e.get('_risk_base_usd', portfolio.risk_base(value)))))
    portfolio.service_budget(budget_before, post, pair_before=pair_before, pair_after=pair_after)
    result = {
        "positions": deepcopy(current),
        "balances": deepcopy(balances),
        "loss_usd": str(loss),
    }
    if candidate["action"] == "RECENTER" and plan.params[3]:
        result["balances_before"] = deepcopy(before)
        result["swap_params"] = list(plan.params)
        result['swap_protocol_fee'] = sim['pool_poststate']['protocol_fee']
    if candidate["action"] == "CLAIM":
        # Bind floors to the approved inventory, not a later donation/debit.
        result["balances_before"] = deepcopy(before)
    return result


def _forecast_bound(e, pool, band):
    """Bind supplied production history to this remint, never another range.

    Explicit trusted injected providers predate detailed forecast receipts; their
    existing contract stays unchanged. Production receipts must be self-consistent.
    """
    if "forecast_evidence" not in e:
        return
    f = e["forecast_evidence"]
    require(
        isinstance(f, dict)
        and tuple(f.get("range", ())) == tuple(band)
        and f.get("pool_id") == pool.pool_id
        and f.get("block_hash") == pool.block_hash,
        "forecast target mismatch",
    )
    inner = f.get("evidence_range", ())
    require(
        len(inner) == 2
        and band[0] <= inner[0] < inner[1] <= band[1]
        and f.get("fee_yield_per_day") == pool.fee_yield_per_day
        and not f.get("reason_codes")
        and f.get("continuity", {}).get("last_hash") == pool.block_hash
        and f.get("samples", [{}])[-1].get("block_hash") == pool.block_hash,
        "forecast receipt mismatch",
    )


def check_factory(*, rpc, risk_report_provider, service_evidence):
    # One factory belongs to one controller cycle, as for OPEN. Reuse only the
    # exact block/identity/asset-bound raw report under its ORIGINAL expiry;
    # snapshot, calldata decoding, economics and simulation remain independent.
    risk_cache = {}

    def check(candidate, *, manager, operator, now, history):
        import controller
        from mandate import _risk

        with localcontext(Context(prec=200)):
            head = rpc("eth_getBlockByNumber", [hex(candidate["block"]), False])
            require(
                head["hash"] == candidate["block_hash"]
                and 0 <= now - int(head["timestamp"], 16) <= 120,
                "stale service proposal",
            )
            read = controller._planner(rpc)
            inv, value = snapshot(rpc, read, manager, operator, head)
            plan = decode(candidate, inv, manager, operator)
            if candidate['action'] == 'TOPUP':
                import topup_mandate

                return topup_mandate.check(candidate,manager=manager,operator=operator,now=now,
                    history=history,rpc=rpc,read=read,head=head,inv=inv,value=value,plan=plan,
                    risk_provider=risk_report_provider,evidence_provider=service_evidence,risk_cache=risk_cache)
            # Fresh public risk remains a shared fail-closed prerequisite before
            # expensive replay. _risk revalidates the original report on every
            # use and reacquires on expiry or raw-report change.
            checked, expires = _risk(
                risk_report_provider,
                manager=manager, operator=operator, head=head,
                symbols=("ETH", "USDC", "cbBTC") if any(
                    r["currency1"] == valuation.TOKENS["cbBTC"] for r in inv["positions"]
                ) or int(value["assets"]["cbBTC"]["free_raw"]) else ("ETH", "USDC"),
                now=now, cache=risk_cache,
            )
            e = evidence(
                service_evidence, manager, operator, head, now, candidate["calldata"]
            )
            # Independently re-evaluate economic policy on freshly collected state,
            # not candidate expectations, fees, principal or execution flags.
            h = deepcopy(history)
            h.update(
                inventory=inv,
                valuation=value,
                pools=e["pools"],
                policy=e["policy"],
                risk_stop=e["risk_stop"],
            )
            for salt, claim in e["claims"].items():
                h["positions"][salt]["claim_evidence"] = deepcopy(claim)
            servicing._check(manager, operator, now, h)
            observations = servicing._observations(h, now)
            fees = servicing._fee_evidence(h)
            proposal = decision.decide(
                value,
                inv,
                e["pools"],
                now=now,
                policy=servicing.service_policy(h, e["policy"]),
                maintenance=observations,
            )
            if plan.operation == "recenter" and plan.params[3]:
                import recenter_swap

                regenerated = recenter_swap.prepare(
                    manager, operator, now=now, history=h, salt=plan.salt,
                    amount=plan.params[3], read=read, head=head,
                    target_usd=candidate.get("allocation", {}).get("target_usd"),
                    gas_cost_usd=e["gas_cost_upper_usd"],
                    min_amount_out=plan.params[5],
                )
                require(regenerated["calldata"] == candidate["calldata"], "independent swap parameters veto")
                require(regenerated['allocation'] == candidate.get('allocation'), 'independent allocation veto')
                require(regenerated['expected_postconditions'] == candidate.get('expected_postconditions'),
                        'independent allocation display veto')
                proposal = dict(regenerated,
                    tick_lower=plan.params[0], tick_upper=plan.params[1], liquidity=plan.params[-1])
            if proposal["reason"] == "existing_positions" and fees:
                proposal = servicing._claim_decision(
                    h, e["policy"], observations, now, fees
                )
            require(
                proposal["action"] == candidate["action"]
                and proposal["salt"] == plan.salt,
                "independent service decision veto",
            )
            if candidate["action"] == "RECENTER":
                require(
                    plan.params[:2] == (proposal["tick_lower"], proposal["tick_upper"])
                    and plan.params[-1] >= proposal["liquidity"],
                    "independent recenter geometry veto",
                )
            maintenance.simulate(plan, rpc=rpc)
            amounts = {}
            expected = outcome(
                candidate, plan, inv, value, e, manager, operator, head, amounts=amounts
            )
            return {
                **amounts,
                "chain_id": 8453,
                "manager": manager,
                "operator": operator,
                "action": candidate["action"],
                "block_hash": head["hash"],
                "checked_at": max(checked, e["checked_at"]),
                "expires_at": min(expires, e["expires_at"]),
                "complete": True,
                "critical": False,
                "calldata": candidate["calldata"],
                "prior_positions": inv["positions"],
                **({'allocation': deepcopy(candidate['allocation']),
                    'allocation_display': deepcopy(candidate['expected_postconditions'])}
                   if len(plan.params) == 9 else {}),
                "expected_service": expected,
                "total_cost_upper_usd": str(e["total_cost_upper_usd"]),
                "risk_base_usd": str(portfolio.risk_base(value)),
            }

    return check


def recheck(*, rpc, read, manager, operator, head, candidate, approved, provider, now):
    """Fixed approved call at one refreshed pin; never replan or chase a block."""
    with localcontext(Context(prec=200)):
        if candidate.get('action') == 'TOPUP':
            import topup_mandate

            return topup_mandate.recheck(rpc=rpc,read=read,manager=manager,operator=operator,
                head=head,candidate=candidate,approved=approved,provider=provider,now=now)
        inv, value = snapshot(rpc, read, manager, operator, head)
        rec._unchanged_positions(approved["prior_positions"], inv["positions"])
        plan = decode(candidate, inv, manager, operator)
        e = evidence(provider, manager, operator, head, now, candidate["calldata"])
        if plan.operation == "recenter" and plan.params[3]:
            import recenter_swap

            require(candidate["calldata"] == approved["calldata"]
                    and list(plan.params) == approved["expected_service"]["swap_params"]
                    and approved["checked_at"] <= now <= approved["expires_at"],
                    "swap refresh changed/expired authority")
            row = next(r for r in inv["positions"] if r["salt"] == plan.salt)
            e["_refresh_price_limit"] = recenter_swap.refresh_quote(read, manager, head, row, plan)
            require(isinstance(approved.get("swap_bounds"), dict), "missing original swap bounds")
            e["_swap_bounds"] = deepcopy(approved["swap_bounds"])
            require(candidate.get("allocation") == approved.get("allocation"), "allocation refresh changed")
            require(candidate.get('expected_postconditions') == approved.get('allocation_display'),
                    'allocation display refresh changed')
        maintenance.simulate(plan, rpc=rpc)
        e["_risk_base_usd"] = approved.get("risk_base_usd", portfolio.risk_base(value))
        current = outcome(candidate, plan, inv, value, e, manager, operator, head)
        # Only USDC excess has receipt-scoped transfer evidence.
        expected = deepcopy(approved["expected_service"])
        if candidate["action"] == "CLAIM":
            require(
                current["balances"][rec.USDC] >= expected["balances"][rec.USDC],
                "claim proceeds left original floors",
            )
            expected["balances"][rec.USDC] = current["balances"][rec.USDC]
        swapping = plan.operation == "recenter" and plan.params[3] != 0
        previous_hash = approved.get("service_refresh", {}).get("block_hash", approved["block_hash"])
        if not swapping or head["hash"] == previous_hash:
            require(current == expected, "service outcome left original bounds")
        require(
            D(e["total_cost_upper_usd"]) <= D(approved["total_cost_upper_usd"]),
            "service cost evidence worsened",
        )
        if swapping:
            # Update evidence only, not the original authority/cost/expiry/bounds.
            # The controller persists this exact expectation after its final gate.
            approved["expected_service"] = current
            approved["service_refresh"] = {"block_hash": head["hash"],
                                           "block": head["number"], "checked_at": now}
        return value


def execution_cost(approved, value, gas_usd):
    """Use the real signed envelope ceiling, never only its estimated gas use."""
    expected = approved["expected_service"]
    if approved.get('action') == 'TOPUP':
        import recenter_swap

        w=expected['topup_words']
        row=next(r for r in approved['prior_positions'] if int(r['salt'],16)==w[1])
        return recenter_swap.cost_bound(w[5],w[7],(row['currency0'],row['currency1']),
            value,gas_usd,D(expected['loss_usd']))
    if expected.get("swap_params"):
        import recenter_swap

        params = expected["swap_params"]
        salt = "0x" + approved["calldata"][10:74]
        row = next(r for r in approved["prior_positions"] if r["salt"] == salt)
        return recenter_swap.cost_bound(params[3], params[5],
            (row["currency0"], row["currency1"]), value, gas_usd, D(expected["loss_usd"]))
    return D(gas_usd) + D(expected["loss_usd"])
