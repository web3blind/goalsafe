"""USDC-funded RECENTER alternatives. Pure planning plus injected pinned reads.

No permit, transport, signing or execution. Admission repeats the same calculation
on independently collected state; stateful proof is mandatory after this estimate.
"""

from copy import deepcopy
from decimal import Decimal as D
from fractions import Fraction

import capped_recenter
import decision
import inventory
import maintenance
import oracle_check as oc
import portfolio
import rebalance
import recenter_quote
import servicing
import valuation

# A bounded fourth input can fund growth of either incumbent in a two-LP
# account. Every amount still passes the independent minOut/cost/funding gates.
SIZES = (1_600_000, 3_000_000, 6_000_000, 8_000_000)
SWAP = "0x" + oc.digest(
    b"Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)"
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def quoted(read, manager, head, row, band, amount):
    pool = next(
        p
        for p in read._pools(
            manager, {"blockHash": head["hash"], "requireCanonical": True}
        )
        if p["pool_id"] == row["pool_id"]
    )
    state = read._state(pool, head)
    require(state["tick"] == row["current_tick"], "swap quote tick mismatch")
    return recenter_quote.quote(read, pool, state, head, *band, amount)


def prepare(
    manager,
    operator,
    *,
    now,
    history,
    salt,
    amount,
    read,
    head,
    gas_cost_usd=None,
    target_usd=None,
    min_amount_out=None,
):
    """One fixed size; fees never fund the swap or replacement principal."""
    h = deepcopy(history)
    h["_service_option"] = ("RECENTER", salt)
    servicing._check(manager, operator, now, h)
    require(not h["risk_stop"], "portfolio risk veto")
    require(h["last_run_at"] is None or now - h["last_run_at"] >= 3600, "hourly gate")
    v, inv = h["valuation"], h["inventory"]
    require(
        v["block_hash"] == head["hash"] and v["block"] == int(head["number"], 16),
        "swap pin mismatch",
    )
    portfolio.bind(v, inv)  # Original stress budget is never waived.
    policy = servicing.service_policy(h, h["policy"])
    observations = servicing._observations(h, now)
    base = decision.decide(
        v, inv, h["pools"], now=now, policy=policy, maintenance=observations
    )
    require(
        base["reason"] in {"existing_positions", "confirmed_outside_positive_carry"},
        "shared service veto",
    )
    row = next(r for r in inv["positions"] if r["salt"] == salt)
    obs = next(o for o in observations if o.salt == salt)
    require(
        not row["tick_lower"] <= row["current_tick"] < row["tick_upper"]
        and obs.outside_samples >= max(2, policy.outside_confirmations)
        and now - max(obs.last_action_at, row["opened_at"])
        >= max(3600, policy.cooldown_seconds),
        "swap recenter not due",
    )
    pool = next(p for p in h["pools"] if p.pool_id == row["pool_id"])
    band = decision._band(pool, policy)
    require(band is not None, "no service band")
    prices = {s: D(a["price_usd"]) for s, a in v["assets"].items()}
    require(decision._pool_eligible(pool, v, policy, prices), "swap pool veto")
    q = quoted(read, manager, head, row, band, amount)
    stable_symbol = 'USDC'
    volatile = pool.token1 if pool.token0 == stable_symbol else pool.token0
    oracle_value = (Fraction(amount) * Fraction(prices[stable_symbol]) / 10**6
                    * Fraction(999,1000) * 10**valuation.DECIMALS[volatile] / Fraction(prices[volatile]))
    oracle_floor = -(-oracle_value.numerator // oracle_value.denominator)
    q['min_amount_out'] = max(q['min_amount_out'], oracle_floor)
    pair = (row['currency0'], row['currency1'])
    gas_ceiling = pool.operation_cost_usd if gas_cost_usd is None else gas_cost_usd
    if min_amount_out is not None:
        require(type(min_amount_out) is int and min_amount_out >= q['min_amount_out'],
                'approved minOut below independent protections')
        q['min_amount_out'] = min_amount_out
    elif cost_bound(amount, q['min_amount_out'], pair, v, gas_ceiling) > policy.max_operation_cost_usd:
        # Cheap already-compliant swaps retain their original protection. Only
        # an unaffordable slippage tail needs the additional zero-loss floor.
        q['min_amount_out'] = max(q['min_amount_out'], zero_loss_minimum(amount, pair, v))
    require(q['quoted_amount_out'] >= q['min_amount_out'], 'quote below agreed minOut')
    priced = next(r for r in v["positions"] if r["salt"] == salt)
    symbols = (pool.token0, pool.token1)
    # Size is independent of the exact-input quote. Only current principal and
    # idle funds of this pair are available; another LP is never pre-spent.
    goal = D(priced['principal_usd']) if target_usd is None else rebalance.decimal(target_usd)
    sizing = rebalance.mint_budget(v, row, band, goal, swap=q)
    caps, floor, ceiling = sizing['caps'], sizing['min_liquidity'], sizing['principal_ceiling_usd']
    cap = min(goal, policy.max_position_usd,
              policy.max_total_lp_usd - portfolio.lp(v) + D(priced['principal_usd']),
              pool.depth_usd * policy.max_depth_fraction)
    require(ceiling <= cap, 'allocation principal/depth cap')
    stable = symbols.index('USDC')
    reserve_raw = 0
    endpoint_amounts = [decision._amounts(floor, *band, sqrt)
                       for sqrt in (pool.sqrt_price_x96, q["swap_price_limit"])]
    dollars = [prices[s] / 10 ** decision.DECIMALS[s] for s in symbols]
    fit = {"liquidity": floor,
           "amounts_raw": tuple(min(raw[i] for raw in endpoint_amounts) for i in range(2)),
           "principal_usd": min(sum(D(n)*p for n,p in zip(raw,dollars)) for raw in endpoint_amounts)}
    cost = cost_bound(amount, q["min_amount_out"],
                      (row["currency0"], row["currency1"]), v,
                      pool.operation_cost_usd if gas_cost_usd is None else gas_cost_usd)
    profit = fit["principal_usd"] * pool.fee_yield_per_day * policy.horizon_days
    require(
        cost <= policy.max_operation_cost_usd and profit > cost * policy.cost_multiple,
        "swap carry/cost veto",
    )
    post = deepcopy(v)
    target = next(r for r in post["_prior_positions"] if r["salt"] == salt)
    target.update(
        tick_lower=band[0], tick_upper=band[1], liquidity=str(fit["liquidity"])
    )
    for i, s in enumerate(symbols):
        # Reserve was subtracted only for the sizing calculation.
        free = (
            int(v["assets"][s]["free_raw"])
            + int(priced["principal_raw"][i])
            - fit["amounts_raw"][i]
        )
        free += -amount if i == stable else q["min_amount_out"]
        post["assets"][s]["free_raw"] = str(free)
    portfolio.service_budget(v, post, pair_before=Fraction(D(priced["principal_usd"])),
                             pair_after=Fraction(fit["principal_usd"]))
    plan = capped_recenter.build(servicing._context(manager, operator, inv),
        servicing._position(row), salt,
        (*band, q["zero_for_one"], amount, q["swap_price_limit"], q["min_amount_out"],
         *caps, floor))
    call = maintenance.build_call(plan)
    return {
        "action": "RECENTER",
        "reason": "confirmed_outside_positive_carry",
        "salt": salt,
        "pool_id": row["pool_id"],
        "block": inv["block"],
        "block_hash": inv["block_hash"],
        "principal": 0,
        "eth_usd": prices["ETH"],
        "calldata": call["data"],
        "call": call,
        "expected_net_usd": profit - cost,
        "execution_authorized": False,
        "postconditions_verified": False,
        "allocation": {"target_usd": str(goal), "old_principal_usd": str(priced["principal_usd"]),
                       "sibling_principal_usd": str(portfolio.lp(v)-D(priced["principal_usd"])),
                       "pair_cap_usd": "40", "total_cap_usd": "50"},
        "expected_postconditions": {
            "salt": salt,
            "position_count": len(inv["positions"]),
            "tick_lower": band[0],
            "tick_upper": band[1],
            "min_liquidity": fit["liquidity"],
            "mint_cap0_raw": caps[0],
            "mint_cap1_raw": caps[1],
            "mint_principal_ceiling_usd": str(ceiling),
            "swap_amount_in": amount,
            "min_amount_out": q["min_amount_out"],
            "max_position_principal_usd": str(cap),
            "min_free_usdc_raw": reserve_raw,
            "other_positions_unchanged": True,
        },
    }


def swap_event(logs, manager, row, params, *, protocol_fee=0):
    """Exactly one operation-local swap, full exact input, bounded price/output."""
    direction, amount, limit, minimum = params[2:6]
    require(type(protocol_fee) is int and 0 <= protocol_fee < 2**24
            and (protocol_fee & 4095) <= 1000 and (protocol_fee >> 12) <= 1000,
            'invalid swap protocol fee')
    directional = (protocol_fee & 4095) if direction else (protocol_fee >> 12)
    combined_fee = directional + row['fee'] - directional * row['fee'] // 1000000
    account = "0x" + format(int(manager, 16), "064x")
    found = []
    for log in logs:
        topics = log.get("topics", [])
        if log.get("address") == inventory.POOL_MANAGER and topics[:1] == [SWAP]:
            require(len(topics) == 3, "invalid swap topics")
            if topics[2] == account:
                require(topics[1] == row["pool_id"], "unexpected swap pool")
                words = oc.words(log["data"], 6)
                a, b = (inventory.narrow_signed(w, 128) for w in words[:2])
                output = b if direction else a
                debit = a if direction else b
                require(
                    debit == -amount and output >= minimum and output < 2**128,
                    "swap input/output mismatch",
                )
                sqrt, tick = words[2], inventory.narrow_signed(words[4], 24)
                require(
                    0 < words[3] < 2**128
                    and words[5] == combined_fee
                    and valuation.sqrt_at_tick(tick)
                    <= sqrt
                    < valuation.sqrt_at_tick(tick + 1)
                    and (sqrt >= limit if direction else sqrt <= limit),
                    "swap price/fee mismatch",
                )
                found.append((output, sqrt, tick))
    require(len(found) == 1, "exactly one recenter swap required")
    return found[0]


def accounting(plan, old, new, before, after, value, retained, sim, *, price_limit=None):
    """Burn at pre-price, mint at proven post-swap price; protect net fees."""
    state = sim["pool_poststate"]
    output, sqrt, tick = swap_event(sim["logs"], plan.context.manager, old, plan.params,
                                    protocol_fee=state['protocol_fee'])
    require(
        state["initialized"]
        and int(state["active_liquidity"]) > 0
        and int(state["sqrt_price_x96"]) == sqrt
        and state["tick"] == tick
        and state["lp_fee"] == old["fee"],
        "swap post-pool mismatch",
    )
    prior_sqrt = int(
        next(r for r in value["positions"] if r["salt"] == old["salt"])[
            "sqrt_price_x96"
        ]
    )
    direction, amount, limit, _ = plan.params[2:6]
    require(
        (limit <= sqrt <= prior_sqrt if direction else prior_sqrt <= sqrt <= limit),
        "swap price direction mismatch",
    )
    if price_limit is not None:
        require(sqrt >= price_limit if direction else sqrt <= price_limit,
                "swap exceeds refreshed price limit")
    pair = (old["currency0"], old["currency1"])
    stable = pair.index(valuation.TOKENS["USDC"])
    released = valuation.principal_amounts(
        int(old["liquidity"]), old["tick_lower"], old["tick_upper"], prior_sqrt
    )
    minted = valuation.principal_amounts(
        int(new["liquidity"]), new["tick_lower"], new["tick_upper"], sqrt
    )
    require(
        set(retained) == set(pair)
        and all(type(n) is int and n >= 0 for n in retained.values()),
        "unproven retained swap fees",
    )
    swap = [-amount if i == stable else output for i in range(2)]
    residuals = [
        released[i] + before[a] + retained[a] + swap[i] - minted[i] - after[a]
        for i, a in enumerate(pair)
    ]
    require(
        all(0 <= n <= 1 for n in residuals)
        and all(after[a] >= retained[a] for a in pair),
        "swap fee/principal attribution failed",
    )
    prices = {
        a: D(value["assets"][s]["price_usd"]) / 10 ** valuation.DECIMALS[s]
        for s, a in valuation.TOKENS.items()
        if a in pair
    }
    # This operation's guaranteed output can cover its own mint rounding. It
    # cannot pay gas, finance extra capital or credit another asset/position.
    loss = max(D(0), D(amount) * prices[pair[stable]]
               - D(output) * prices[pair[1 - stable]]
               + sum(D(n) * prices[a] for n, a in zip(residuals, pair)))
    return sqrt, tick, minted, loss


def zero_loss_minimum(amount, pair, value):
    """Integer signed output floor covering input plus one raw mint dust/asset.

    Deterministic at the planning pin, independent of fee suggestions. This is
    an extra protection, never a relaxation of the oracle/quote/price limits.
    Only the same swap's enforced output is used, not a favorable forecast.
    """
    units = {a: Fraction(value['assets'][s]['price_usd']) / 10**valuation.DECIMALS[s]
             for s, a in valuation.TOKENS.items() if a in pair}
    stable = valuation.TOKENS['USDC']
    require(type(amount) is int and amount > 0 and len(units) == 2
            and stable in units and all(p > 0 for p in units.values()),
            'invalid zero-loss minOut inputs')
    volatile = next(a for a in pair if a != stable)
    exact = (amount * units[stable] + sum(units.values())) / units[volatile]
    return -(-exact.numerator // exact.denominator)


def cost_bound(amount, minimum, pair, value, gas_usd, actual_loss=D(0)):
    """One gas ceiling plus nonnegative NET signed-minOut loss, including mint dust.

    Input - minimum output + at most one raw unit/asset is one operation's
    worst conversion loss. Clamp the sum, not its swap leg separately: an
    enforced output surplus may cover its own dust but never discount gas.
    Never subtract the simulated swap loss from a total to guess the gas. Gas is
    an explicit independently collected ceiling. Discovery is not an allowance
    to omit the signed slippage tail at admission or a later pin.
    """
    gas, actual_loss = D(gas_usd), D(actual_loss)
    require(gas.is_finite() and gas > 0 and actual_loss.is_finite()
            and actual_loss >= 0, "invalid independent gas/loss ceiling")
    units = {a: D(value["assets"][s]["price_usd"]) / 10**valuation.DECIMALS[s]
             for s, a in valuation.TOKENS.items() if a in pair}
    require(len(units) == 2 and all(p.is_finite() and p > 0 for p in units.values()),
            "invalid swap cost prices")
    stable = valuation.TOKENS["USDC"]
    volatile = next(a for a in pair if a != stable)
    worst = max(D(0), D(amount)*units[stable] - D(minimum)*units[volatile]
                + sum(units.values()))
    return gas + max(worst, actual_loss)


def refresh_quote(read, manager, head, row, plan):
    """Refresh fixed absolute protections; a better quote need not raise minOut.

    Fresh direct/depth quotes retain their own impact gates. Both the original
    signed limit and the refreshed relative limit constrain the actual simulated
    post-price; checkOp also verifies the ORIGINAL signed parameters at this pin.
    """
    import entry
    import shadow

    q = quoted(read, manager, head, row, plan.params[:2], plan.params[3])
    direction, amount, limit, minimum = plan.params[2:6]
    pool = next(p for p in read._pools(manager, entry._pin(head))
                if p["pool_id"] == row["pool_id"])
    quoted_out = read._quote(pool, read._state(pool, head), direction, amount, entry._pin(head))
    require(type(quoted_out) is int and quoted_out > 0
            and (quoted_out * 999 + 999)//1000 == q["min_amount_out"],
            "inconsistent pinned swap quote")
    checked = read._view(shadow.ORACLE, shadow.CHECK, entry._pin(head),
                         *pool["key"], int(direction), amount, limit, *plan.params[:2])[0]
    require(q["zero_for_one"] == direction and quoted_out >= minimum
            and type(checked) is int and checked == 1,
            "swap quote left approved bounds")
    return q["swap_price_limit"]
