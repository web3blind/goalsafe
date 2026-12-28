"""Deterministic Base Volatile economic proposals; no I/O or execution.

API: decide(valuation, inventory, pools, *, now, policy, maintenance=()) -> dict.
valuation/inventory are existing collect() reports from the SAME safe block.
Pool is a caller-normalized, independently verified/authorized market snapshot;
observed_ticks must be chronological samples ending at the current tick over the
intended risk horizon. Timestamped sampling/provenance is not verified here.
Active/adaptive ideas retained: confirmed outside samples, cooldown, event veto,
explicit inventory and conversion stress. Their paper allocations, gas charges,
86400-second cooldown, 4% triggers and fixed widths are NOT reused as defaults.
Reserve target in USDC units = min(50, principal_usd / USDC_price *
min(1, reserve_fraction + reserve_move_multiplier * observed_price_excursion)).
The target may exceed free USDC: no new LP is proposed unless it remains funded
(after burn for RECENTER). It is a target, not a claim of actual reserved balance.
Fee yield is a conservative caller forecast (USD fees / USD principal / day),
NOT active liquidity or a promise. depth_usd is executable depth at caller's
slippage limit, NOT TVL. operation_cost_usd includes all fees and execution loss.
All economic parameters are explicit Policy inputs, not replay's paper constants.
Amounts are mint-rounded raw-unit ceilings; no swaps are assumed or proposed.
Outputs are Decimal USD values, ints, strings and bools (not JSON serialized).
Principal excludes unknown unclaimed fees, as in valuation.collect().
"""

from dataclasses import dataclass, replace
from decimal import ROUND_CEILING, Context, localcontext
from decimal import Decimal as D

from valuation import Q96, sqrt_at_tick

DECIMALS = {"ETH": 18, "USDC": 6, "cbBTC": 8, "USDT": 6}
PRIMARY = {("ETH", "USDC"), ("USDC", "cbBTC")}


@dataclass(frozen=True)
class Policy:
    """Explicit economic/risk bounds; decimal fields require finite Decimal.

    max_volatile_fraction is a legacy research field, not a bounded portfolio admission cap.
    The live mandate uses one marked capital budget including idle volatile assets. LP caps are USD
    principal. Range widths are tick distances after spacing rounding. Required
    history cadence/horizon, yield assumptions and costs are caller responsibilities.
    No paper defaults, drawdown benchmark, turnover history or gas-wallet reserve.
    """

    max_age_seconds: int
    reserve_fraction: D
    reserve_move_multiplier: D
    max_total_lp_usd: D
    max_position_usd: D
    min_position_usd: D
    max_volatile_fraction: D
    max_depth_fraction: D
    min_half_width_ticks: int
    max_half_width_ticks: int
    range_multiplier: D
    horizon_days: D
    cost_multiple: D
    max_operation_cost_usd: D
    max_spot_deviation: D
    cooldown_seconds: int
    outside_confirmations: int


@dataclass(frozen=True)
class Pool:
    """Normalized economics with optional informational sample times.

    observed_at is epoch seconds aligned with observed_ticks, or None when
    unavailable. It supplies AI context only, not decision/authority evidence;
    timestamped sampling/provenance remains the caller's responsibility.
    """

    pool_id: str
    token0: str
    token1: str
    block_hash: str
    tick: int
    sqrt_price_x96: int
    tick_spacing: int
    observed_ticks: tuple[int, ...]
    verified: bool
    authorized: bool
    blocked: bool
    depth_usd: D
    fee_yield_per_day: D
    operation_cost_usd: D
    observed_at: tuple[int, ...] | None = None


@dataclass(frozen=True)
class Observation:
    """Caller-persisted consecutive OUTSIDE samples; reset to zero on re-entry.

    last_action_at includes opening/recentering/claim. None fees means unknown,
    never zero. Evidence must describe this snapshot, not historical fee totals.
    claim_cost_usd, when present, is this salt's all-in CLAIM bound, separate
    from the Pool's RECENTER economics; otherwise the pool cost is used.
    """

    salt: str
    outside_samples: int
    last_action_at: int
    claimable_fees_usd: D | None
    claim_cost_usd: D | None = None


def _service(
    v, inv, pools, policy, evidence, now, free, prices, reserve, nav, volatile
):
    by_pool = {p.pool_id: p for p in pools}
    observations = {e.salt: e for e in evidence}
    valued = {r["salt"]: r for r in v["positions"]}
    lp_usd = sum(D(r["principal_usd"]) for r in v["positions"])
    for row in sorted(inv["positions"], key=lambda r: r["salt"]):
        if row["pool_id"] not in by_pool:
            return _result("REVIEW", "position_pool_unusable", salt=row["salt"])
    committed = lp_usd + sum(D(free[s]) * prices[s] / 10 ** DECIMALS[s]
                             for s in ("ETH", "cbBTC"))
    for row in sorted(inv["positions"], key=lambda r: r["salt"]):
        pool = by_pool[row["pool_id"]]
        obs = observations.get(row["salt"])
        if (
            obs is None
            or now - max(obs.last_action_at, row["opened_at"]) < policy.cooldown_seconds
        ):
            continue
        old = valued[row["salt"]]
        outside = not row["tick_lower"] <= pool.tick < row["tick_upper"]
        if outside and obs.outside_samples >= policy.outside_confirmations:
            available = free.copy()
            for symbol, raw in zip(old["symbols"], old["principal_raw"]):
                available[symbol] += int(raw)
            proposal = _opening(
                pool,
                replace(
                    policy,
                    max_total_lp_usd=max(policy.max_total_lp_usd, committed),
                    max_position_usd=min(
                        policy.max_position_usd, D(old["principal_usd"])
                    ),
                ),
                available,
                prices,
                reserve,
                nav,
                sum(D(available[s]) * prices[s] / 10 ** DECIMALS[s]
                    for s in ("ETH", "cbBTC")),
                lp_usd - D(old["principal_usd"]),
            )
            if proposal:
                proposal.update(
                    action="RECENTER",
                    reason="confirmed_outside_positive_carry",
                    salt=row["salt"],
                    swap_amount_in=0,
                    released_principal_raw=tuple(old["principal_raw"]),
                )
                return proposal
        # claimFees(salt) is not the pool's RECENTER or a sibling salt's quote.
        claim_cost = (
            pool.operation_cost_usd
            if obs.claim_cost_usd is None
            else obs.claim_cost_usd
        )
        if (
            obs.claimable_fees_usd is not None
            and claim_cost <= policy.max_operation_cost_usd
            and obs.claimable_fees_usd > claim_cost * policy.cost_multiple
        ):
            return _result(
                "CLAIM",
                "known_fees_exceed_cost_hurdle",
                salt=row["salt"],
                pool_id=pool.pool_id,
                expected_net_usd=obs.claimable_fees_usd - claim_cost,
                reserve_usdc=reserve,
            )
    return _result("HOLD", "existing_positions", reserve_usdc=reserve)


def _decimal(value, *, positive=False):
    if (
        not isinstance(value, D)
        or not value.is_finite()
        or value < 0
        or (positive and value == 0)
    ):
        raise ValueError("finite nonnegative Decimal required")
    return value


def _validate(policy, pools, now, maintenance):
    if type(now) is not int or now < 0:
        raise ValueError("invalid clock")
    for name in (
        "max_age_seconds",
        "min_half_width_ticks",
        "max_half_width_ticks",
        "cooldown_seconds",
        "outside_confirmations",
    ):
        value = getattr(policy, name)
        if type(value) is not int or value <= 0:
            raise ValueError("positive integer policy required")
    for name in (
        "reserve_fraction",
        "reserve_move_multiplier",
        "max_total_lp_usd",
        "max_position_usd",
        "min_position_usd",
        "max_volatile_fraction",
        "max_depth_fraction",
        "range_multiplier",
        "horizon_days",
        "cost_multiple",
        "max_operation_cost_usd",
        "max_spot_deviation",
    ):
        _decimal(getattr(policy, name))
    if (
        not 0 <= policy.reserve_fraction <= 1
        or not 0 < policy.max_volatile_fraction <= 1
        or not 0 < policy.max_depth_fraction <= 1
        or not 0 <= policy.max_spot_deviation < 1
        or not 0
        < policy.min_position_usd
        <= policy.max_position_usd
        <= policy.max_total_lp_usd
        or policy.horizon_days <= 0
        or policy.cost_multiple < 1
        or policy.range_multiplier < 1
        or policy.min_half_width_ticks > policy.max_half_width_ticks
    ):
        raise ValueError("inconsistent economic policy")
    if len({p.pool_id for p in pools}) != len(pools):
        raise ValueError("duplicate pools")
    for p in pools:
        if (
            type(p.tick_spacing) is not int
            or not 1 <= p.tick_spacing <= 32767
            or type(p.tick) is not int
            or not -887272 <= p.tick < 887272
            or type(p.sqrt_price_x96) is not int
            or not sqrt_at_tick(p.tick) <= p.sqrt_price_x96 < sqrt_at_tick(p.tick + 1)
            or any(
                type(t) is not int or not -887272 <= t <= 887272
                for t in p.observed_ticks
            )
        ):
            raise ValueError("invalid pool geometry")
        for value in (p.depth_usd, p.fee_yield_per_day, p.operation_cost_usd):
            _decimal(value)
        if any(type(x) is not bool for x in (p.verified, p.authorized, p.blocked)):
            raise ValueError("boolean evidence required")
    if len({e.salt for e in maintenance}) != len(maintenance):
        raise ValueError("duplicate observations")
    for e in maintenance:
        if (
            type(e.outside_samples) is not int
            or e.outside_samples < 0
            or type(e.last_action_at) is not int
            or not 0 <= e.last_action_at <= now
        ):
            raise ValueError("invalid observation")
        if e.claimable_fees_usd is not None:
            _decimal(e.claimable_fees_usd)
        if e.claim_cost_usd is not None:
            _decimal(e.claim_cost_usd, positive=True)


def _pool_eligible(p, v, policy, prices):
    if (
        p.block_hash != v["block_hash"]
        or (p.token0, p.token1) not in PRIMARY
        or p.verified is not True
        or p.authorized is not True
        or p.blocked
        or len(p.observed_ticks) < 2
        or p.observed_ticks[-1] != p.tick
        or p.depth_usd <= 0
        or p.operation_cost_usd > policy.max_operation_cost_usd
    ):
        return False
    if any(
        v["assets"][s]["oracle"]["usable"] is not True or prices[s] <= 0
        for s in (p.token0, p.token1)
    ):
        return False
    spot = (D(p.sqrt_price_x96) / Q96) ** 2
    spot *= D(10) ** (DECIMALS[p.token0] - DECIMALS[p.token1])
    oracle = prices[p.token0] / prices[p.token1]
    return abs(spot / oracle - 1) <= policy.max_spot_deviation


def _accounting_matches(v, inv, prices):
    if len({r["salt"] for r in inv["positions"]}) != len(inv["positions"]) or len(
        {r["salt"] for r in v["positions"]}
    ) != len(v["positions"]):
        return False
    lp = dict.fromkeys(v["assets"], 0)
    for row in v["positions"]:
        if (
            row["status"] != "valued_principal"
            or len(row["symbols"]) != 2
            or len(row["principal_raw"]) != 2
        ):
            return False
        value = D(0)
        for s, raw in zip(row["symbols"], row["principal_raw"]):
            if s not in lp or int(raw) < 0:
                return False
            lp[s] += int(raw)
            value += D(raw) * prices[s] / 10 ** DECIMALS[s]
        if value != D(row["principal_usd"]):
            return False
    total = D(0)
    for s, a in v["assets"].items():
        raw = int(a["free_raw"]) + int(a["lp_principal_raw"])
        if (
            min(int(a["free_raw"]), int(a["lp_principal_raw"])) < 0
            or int(a["lp_principal_raw"]) != lp[s]
            or (raw and (prices[s] <= 0 or a["oracle"]["usable"] is not True))
        ):
            return False
        total += raw * prices[s] / 10 ** DECIMALS[s]
    return total == D(v["principal_usd"])


def _result(action, reason, **values) -> dict:
    return dict(action=action, reason=reason, execution_authorized=False, **values)


def _amounts(liquidity, lower, upper, price):
    a, b = sqrt_at_tick(lower), sqrt_at_tick(upper)
    x = min(max(price, a), b)
    # Mint requires rounding UP, unlike valuation's burn-floor principal.
    return (
        (liquidity * Q96 * (b - x) + b * x - 1) // (b * x),
        (liquidity * (x - a) + Q96 - 1) // Q96,
    )


def _band(pool, policy):
    excursion = max(pool.observed_ticks) - min(pool.observed_ticks)
    half = max(
        policy.min_half_width_ticks,
        int(
            (excursion * policy.range_multiplier).to_integral_value(
                rounding=ROUND_CEILING
            )
        ),
    )
    if half > policy.max_half_width_ticks:
        return None
    step = pool.tick_spacing
    lower = (pool.tick - half) // step * step
    upper = ((pool.tick + half) // step + 1) * step
    if (
        lower < -887272
        or upper > 887272
        or max(pool.tick - lower, upper - pool.tick) > policy.max_half_width_ticks
    ):
        return None
    return lower, upper


def _opening(pool, policy, free, prices, reserve, nav, volatile, lp_usd):
    band = _band(pool, policy)
    if band is None:
        return None
    lower, upper = band
    symbols = (pool.token0, pool.token1)
    units = [D(10) ** -DECIMALS[s] for s in symbols]
    dollars = [u * prices[s] for s, u in zip(symbols, units)]
    balances = [int(free[s]) for s in symbols]
    stable_index = symbols.index("USDC")
    balances[stable_index] = max(
        0,
        balances[stable_index]
        - int((reserve * 10**6).to_integral_value(rounding=ROUND_CEILING)),
    )
    # The shared marked budget includes idle volatile assets, not an endpoint fraction.
    budget = min(D(50), nav)
    # Service may reduce an appreciated portfolio incrementally; admission
    # independently demands strict reduction of any still-breached limit.
    budget = max(budget, policy.max_total_lp_usd) if lp_usd else budget
    cap = min(
        policy.max_position_usd,
        policy.max_total_lp_usd - lp_usd,
        pool.depth_usd * policy.max_depth_fraction,
    )
    low, high = 0, 2**128 - 1
    while low < high:
        middle = (low + high + 1) // 2
        amounts = _amounts(middle, lower, upper, pool.sqrt_price_x96)
        value = sum(a * p for a, p in zip(amounts, dollars))
        risky_index = 1 - stable_index
        if (
            all(a <= b for a, b in zip(amounts, balances))
            and value <= cap
            and lp_usd + value + volatile - amounts[risky_index] * dollars[risky_index] <= budget
        ):
            low = middle
        else:
            high = middle - 1
    amounts = _amounts(low, lower, upper, pool.sqrt_price_x96)
    value = sum(a * p for a, p in zip(amounts, dollars))
    profit = value * pool.fee_yield_per_day * policy.horizon_days
    if (
        not low
        or value < policy.min_position_usd
        or profit <= pool.operation_cost_usd * policy.cost_multiple
    ):
        return None
    return _result(
        "OPEN",
        "inventory_funded_positive_carry",
        pool_id=pool.pool_id,
        tick_lower=lower,
        tick_upper=upper,
        liquidity=low,
        amount0_raw=amounts[0],
        amount1_raw=amounts[1],
        principal_usd=value,
        reserve_usdc=reserve,
        expected_net_usd=profit - pool.operation_cost_usd,
    )


def decide(valuation, inventory, pools, *, now, policy, maintenance=()):
    """One proposal, never a transaction; no implicit clock, reads, swaps or state.

    Policy/Pool/Observation numeric errors raise ValueError; report dictionaries
    require collect()'s schema. Incomplete/stale/mismatched reports return HOLD.
    REVIEW requests human risk assessment, never automatic liquidation. At most
    one action; any existing LP blocks new OPEN. Maintenance selects by salt,
    after checking every LP's safety; recenter beats claim on the same position.
    OPEN maximizes forecast net carry, then lexicographic pool_id; size is bounded
    by inventory, reserve, principal/depth caps and full-range conversion stress.
    RECENTER burns only the named position and mints from released plus free funds,
    never enlarges its USD principal, never assumes a swap or unclaimed fees.
    CLAIM requires explicit current fee evidence strictly above the cost hurdle.
    OPEN/RECENTER include pool_id, ticks, liquidity, amount{0,1}_raw mint ceilings,
    principal_usd, reserve_usdc target, expected_net_usd. RECENTER adds salt,
    released_principal_raw and swap_amount_in=0. CLAIM adds salt/pool_id/net/reserve.
    Every result includes action, reason and execution_authorized=False.
    Decimal output is intentional; caller must explicitly encode for JSON.
    """
    with localcontext(Context(prec=200)):
        pools, maintenance = tuple(pools), tuple(maintenance)
        _validate(policy, pools, now, maintenance)
        return _decide(valuation, inventory, pools, now, policy, maintenance)


def _decide(v, inv, pools, now, policy, maintenance):
    if (
        v["chain_id"] != 8453
        or inv["chain_id"] != 8453
        or v["block_hash"] != inv["block_hash"]
    ):
        return _result("HOLD", "snapshot_mismatch")
    if not 0 <= now - v["block_timestamp"] <= policy.max_age_seconds:
        return _result("HOLD", "stale_snapshot")
    if v["status"] != "complete" or not v["sequencer"]["passes"]:
        return _result("HOLD", "incomplete_valuation")
    if (
        inv["open_position_count"] != len(inv["positions"])
        or v["open_position_count"] != len(v["positions"])
        or {(r["salt"], r["pool_id"]) for r in v["positions"]}
        != {(r["salt"], r["pool_id"]) for r in inv["positions"]}
    ):
        return _result("HOLD", "inventory_mismatch")
    prices = {
        s: D(a["price_usd"]) if a["price_usd"] is not None else D(0)
        for s, a in v["assets"].items()
    }
    for value in prices.values():
        _decimal(value)
    free = {s: int(a["free_raw"]) for s, a in v["assets"].items()}
    nav = _decimal(D(v["principal_usd"]))
    if not _accounting_matches(v, inv, prices):
        return _result("HOLD", "principal_accounting_mismatch")
    if prices["USDC"] <= 0 or v["assets"]["USDC"]["oracle"]["usable"] is not True:
        return _result("HOLD", "unusable_reserve_currency")
    volatile = sum(
        (
            D(int(a["free_raw"]) + int(a["lp_principal_raw"]))
            * prices[s]
            / 10 ** DECIMALS[s]
            for s, a in v["assets"].items()
            if s in ("ETH", "cbBTC")
        ),
        D(0),
    )
    eligible = [p for p in pools if _pool_eligible(p, v, policy, prices)]
    if not eligible and not inv["positions"]:
        return _result("HOLD", "no_eligible_pool")
    move = max(
        (
            D("1.0001") ** (max(p.observed_ticks) - min(p.observed_ticks)) - 1
            for p in eligible
        ),
        default=D(0),
    )
    reserve = min(
        D(50),
        nav
        / prices["USDC"]
        * min(D(1), policy.reserve_fraction + policy.reserve_move_multiplier * move),
    )
    if inv["positions"]:
        return _service(
            v,
            inv,
            eligible,
            policy,
            maintenance,
            now,
            free,
            prices,
            reserve,
            nav,
            volatile,
        )
    candidates = [
        _opening(p, policy, free, prices, reserve, nav, volatile, D(0))
        for p in eligible
    ]
    candidates = [c for c in candidates if c is not None]
    if not candidates:
        return _result("HOLD", "no_economic_inventory_fit", reserve_usdc=reserve)
    return min(candidates, key=lambda c: (-c["expected_net_usd"], c["pool_id"]))
