"""Read-only Base startup planner; OPEN is a simulated candidate, NOT execution.

prepare(manager, operator, *, now, live=False, options=False) -> dict with action/reason, block (int),
block_hash, calldata, principal (maximum raw USDC debit), expected, eth_usd.
HOLD/REVIEW never carry calldata or spend. Only manager-held USDC is spent;
a single allocate leg buys ETH/cbBTC and mints atomically. Existing LPs are left
to the maintenance caller. Durable hourly admission, news/event and full network
cost gates MUST still run in the caller. No fee/APR forecast is manufactured.

Risk policy below is conservative screening, not an optimal allocation claim:
bounded portfolio: one $50 marked capital budget, up to $40 per pair, no mandatory
USDC reserve or 60% conversion-share veto. 10% of measured two-way depth.
Five historical samples are sparse observations, not realized volatility or a
prediction. No guarantee between samples. Limits never authorize a signature.
"""

import itertools
import json
import time
from copy import deepcopy
from dataclasses import replace
from decimal import Context, localcontext
from decimal import Decimal as D
from fractions import Fraction as F
from math import isqrt
from pathlib import Path

import requests

import decision
import depth
import inventory
import manager_read
import oracle_check as oc
import portfolio
import shadow
import valuation

POLICY = decision.Policy(
    max_age_seconds=300,
    reserve_fraction=D(0),
    reserve_move_multiplier=D(0),
    max_total_lp_usd=D(50),
    max_position_usd=D(40),
    min_position_usd=D(5),
    max_volatile_fraction=D(1),
    max_depth_fraction=D(".1"),
    min_half_width_ticks=600,
    max_half_width_ticks=5000,
    range_multiplier=D(2),
    horizon_days=D(1),
    cost_multiple=D(1),
    max_operation_cost_usd=D(".01"),
    max_spot_deviation=D(".01"),
    cooldown_seconds=3600,
    outside_confirmations=2,
)


def rpc(method, params):
    """Fixed public read transport. No signing/broadcast methods exist here."""
    if method != "eth_getLogs":
        return valuation.rpc(method, params)
    for attempt in range(3):
        response = requests.post(
            "https://base-rpc.publicnode.com",
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            timeout=25,
            allow_redirects=False,
        )
        if response.status_code in (429, 502, 503) and attempt < 2:
            time.sleep(2**attempt)
            continue
        if 300 <= response.status_code < 400:
            raise ValueError("public log redirect rejected")
        response.raise_for_status()
        body = response.json()
        if (
            body.get("id") != 1
            or "error" in body
            or not isinstance(body.get("result"), list)
        ):
            raise ValueError("public log read failed")
        return body["result"]
    raise ValueError("public log read exhausted")


def _result(action, reason, head=None, **fields):
    return {
        "action": action,
        "reason": reason,
        "block": int(head["number"], 16) if head else 0,
        "block_hash": head["hash"] if head else None,
        "calldata": None,
        "principal": 0,
        "expected": None,
        "eth_usd": None,
        "execution_authorized": False,
        **fields,
    }


def _pin(head):
    return {"blockHash": head["hash"], "requireCanonical": True}


def _header(number):
    head = rpc("eth_getBlockByNumber", [hex(number), False])
    valuation._head_valid(head)
    if int(head["number"], 16) != number:
        raise ValueError("header number mismatch")
    return head


def _history(head):
    """Find actual hour boundary, without assuming Base's block interval."""
    end = int(head["number"], 16)
    target = int(head["timestamp"], 16) - POLICY.cooldown_seconds
    distance = min(1800, end)
    old = _header(end - distance)
    while int(old["timestamp"], 16) > target:
        distance = min(distance * 2, end)
        old = _header(end - distance)
        if distance == end and int(old["timestamp"], 16) > target:
            raise ValueError("insufficient history")
    low, high = int(old["number"], 16), end
    while high - low > 1:
        mid = (low + high) // 2
        row = _header(mid)
        if int(row["timestamp"], 16) <= target:
            low, old = mid, row
        else:
            high = mid
    heads = [old] + [_header(low + (end - low) * i // 4) for i in (1, 2, 3)] + [head]
    stamps = [int(h["timestamp"], 16) for h in heads]
    if not 3600 <= stamps[-1] - stamps[0] <= 3660 or any(
        not 0 < b - a <= 1200 for a, b in itertools.pairwise(stamps)
    ):
        raise ValueError("history cadence unavailable")
    return heads


def _view(target, signature, block, *args, count=1):
    return oc.words(
        rpc(
            "eth_call", [{"to": target, "data": shadow.encode(signature, *args)}, block]
        ),
        count,
    )


def _permissions(manager, operator, block):
    def one(sig, *args):
        return _view(manager, sig, block, *args)[0]

    token = one("TOKEN_ID()")
    owner = one("ownerOf(uint256)", token)
    return (
        owner not in (0, int(operator, 16))
        and one("getApproved(uint256)", token) == 0
        and one("operatorCount()") == 1
        and one("operatorList(uint256)", 0) == int(operator, 16)
        and manager_read.boolean(one("operators(address)", int(operator, 16)))
        and not manager_read.boolean(
            one("isApprovedForAll(address,address)", owner, int(operator, 16))
        )
    )


def _pools(manager, block):
    count = _view(manager, "poolCount()", block)[0]
    if not 1 <= count <= 32:
        raise ValueError("pool limit")
    by_address = {int(a, 16): s for s, a in valuation.TOKENS.items()}
    seen, pools = set(), []
    for i in range(count):
        key = _view(manager, "pools(uint256)", block, i, count=5)
        a, b, fee, spacing, hooks = key
        if not a < b or not 0 <= fee < 1000000 or not 1 <= spacing <= 32767 or hooks:
            raise ValueError("invalid allowlisted pool")
        pid = "0x" + oc.digest(depth.abi(*key))
        if pid in seen:
            raise ValueError("duplicate allowlisted pool")
        seen.add(pid)
        symbols = (by_address.get(a), by_address.get(b))
        if symbols not in decision.PRIMARY:
            continue
        pools.append(
            {
                "pool_id": pid,
                "currency0": oc.as_address(a),
                "currency1": oc.as_address(b),
                "fee": fee,
                "tick_spacing": spacing,
                "pair": "/".join(symbols),
                "key": key,
            }
        )
    return pools


def _state(pool, head):
    raw = rpc(
        "eth_call", [{"to": depth.MANAGER, "data": depth.state_data(pool)}, _pin(head)]
    )
    state = depth.decode_state(raw, pool["fee"])
    if not state["initialized"] or int(state["active_liquidity"]) <= 0:
        raise ValueError("inactive pool")
    tick, sqrt = state["tick"], int(state["sqrt_price_x96"])
    if not valuation.sqrt_at_tick(tick) <= sqrt < valuation.sqrt_at_tick(tick + 1):
        raise ValueError("invalid pool geometry")
    return state


def _ceil(value):
    return -(-value.numerator // value.denominator)


def _liquidity(amounts, lower, upper, price):
    a, b = valuation.sqrt_at_tick(lower), valuation.sqrt_at_tick(upper)
    if not a < price < b:
        return 0
    return min(
        amounts[0] * price * b // valuation.Q96 // (b - price),
        amounts[1] * valuation.Q96 // (price - a),
    )


def _sizing(pool, policy, value, reserve, fee):
    """Mint ceilings and USDC-only swap funding; full-range exposure checked."""
    lower, upper = decision._band(pool, policy) or (0, 0)
    if lower == upper:
        return None
    a, b, q = (
        valuation.sqrt_at_tick(lower),
        valuation.sqrt_at_tick(upper),
        valuation.Q96,
    )
    sqrt = pool.sqrt_price_x96
    # Bound squared price movement more tightly than 0.1%, not 0.1% in sqrt(P).
    pmin, pmax = (sqrt * 999501 + 999999) // 1000000, sqrt * 1000499 // 1000000
    if not a < pmin <= sqrt <= pmax < b:
        return None
    symbols = (pool.token0, pool.token1)
    stable = symbols.index("USDC")
    risky = 1 - stable
    prices = {
        s: D(row["price_usd"]) if row["price_usd"] is not None else D(0)
        for s, row in value["assets"].items()
    }
    dollars = [F(prices[s]) / 10 ** decision.DECIMALS[s] for s in symbols]
    risk_budget = portfolio.free_budget(value)
    cap = min(
        int(value["assets"]["USDC"]["free_raw"]) - _ceil(F(reserve) * 10**6),
        50 * 10**6,
        int(policy.max_position_usd / prices["USDC"] * 10**6),
    )
    if cap <= 0:
        return None
    # Exact net spot conversion used only to size the quote request, NOT as a quote.
    spot = F(sqrt**2, q**2)
    rate = (spot if stable == 0 else 1 / spot) * F(1000000 - fee, 1000000)
    # USD/L is convex in sqrt(P); its minimum is at the oracle price, NOT
    # at a range endpoint. A rational lower sqrt bound makes maxL round safely UP.
    product = dollars[0] * dollars[1]
    scale = 2**192
    root_floor = F(
        isqrt(product.numerator * product.denominator * scale**2),
        product.denominator * scale,
    )
    min_value_per_l = 2 * root_floor - dollars[0] * F(q, b) - dollars[1] * F(a, q)
    if min_value_per_l <= 0:
        return None

    def evaluate(liquidity):
        sides = [decision._amounts(liquidity, lower, upper, p) for p in (pmin, pmax)]
        amounts = tuple(max(x[i] for x in sides) for i in (0, 1))
        # Budget measured impact (10 bps) AND the separate minOut haircut (10 bps).
        swap = _ceil(F(amounts[risky], 1) / rate * F(1000, 999) ** 2)
        spend = swap + amounts[stable]
        # Global upper bound on minted L, even if add price differs from the quote.
        max_l = int(sum(x * y for x, y in zip(amounts, dollars)) / min_value_per_l) + 1
        floor = min(_liquidity(amounts, lower, upper, p) for p in (pmin, pmax))
        consumed = min(
            decision._amounts(floor, lower, upper, p)[risky] for p in (pmin, pmax)
        )
        leftover = max(0, _ceil(swap * rate * F(1001, 1000)) - consumed)
        risk = sum(x * y for x, y in zip(amounts, dollars)) + leftover * dollars[risky]
        return amounts, swap, spend, max_l, risk

    low, high = 0, 2**128 - 1
    while low < high:
        mid = (low + high + 1) // 2
        amounts, _, spend, max_l, risk = evaluate(mid)
        lp_usd = sum(x * y for x, y in zip(amounts, dollars))
        if (
            spend <= cap
            and risk <= risk_budget
            and max_l < 2**128
            and lp_usd
            <= F(
                min(
                    policy.max_position_usd,
                    policy.max_total_lp_usd - portfolio.lp(value),
                )
            )
        ):
            low = mid
        else:
            high = mid - 1
    amounts, swap, spend, max_l, risk = evaluate(low)
    floor = min(_liquidity(amounts, lower, upper, p) for p in (pmin, pmax))
    value_usd = sum(x * y for x, y in zip(amounts, dollars))
    if not low or floor <= 0 or value_usd < F(policy.min_position_usd):
        return None
    return {
        "lower": lower,
        "upper": upper,
        "amounts": amounts,
        "swap": swap,
        "spend": spend,
        "min_l": floor,
        "max_l": max_l,
        # Advisory only; round down. A later OPEN requires fresh admission.
        "risk_left_usd": ((risk_budget - risk) * 10**6 // 1) / 10**6,
        "limit": pmin if stable == 0 else pmax,
    }


def _quote(pool, state, direction, amount, block, *, depth_probe=False):
    out, _ = oc.words(
        rpc(
            "eth_call",
            [
                {"to": depth.QUOTER, "data": depth.quote_data(pool, direction, amount)},
                block,
            ],
        ),
        2,
    )
    metrics = depth.metrics(state, direction, amount, out)
    limit = D(30) if depth_probe else D(10)
    if not D("-.1") <= D(metrics["impact_ex_fee_bps"]) <= limit:
        raise ValueError("insufficient executable depth")
    return out


def _range_forecast(manager, operator, pool, heads, states, band, liquidity, value):
    """Same conservative range evidence as servicing; not execution authority.

    OPEN still needs its independent risk/quote/cost/admission checks. Missing
    historical evidence is explicitly zero, not a claim that actual fees are zero.
    """
    from types import SimpleNamespace

    from service_provider import ServiceProvider

    provider = ServiceProvider(manager, operator, rpc=rpc)
    rate, evidence = provider._forecast(
        SimpleNamespace(_view=_view),
        pool,
        heads,
        states,
        band,
        {"liquidity": str(liquidity)},
        value,
    )
    return rate, json.loads(json.dumps(evidence, default=str))


def _candidate(
    manager, operator, pool, heads, value, reserve, *, max_position_usd=None
):
    states = [_state(pool, h) for h in heads]
    portfolio.liquidity_history(states)
    state = states[-1]
    s0, s1 = pool["pair"].split("/")
    model = decision.Pool(
        pool["pool_id"],
        s0,
        s1,
        heads[-1]["hash"],
        state["tick"],
        int(state["sqrt_price_x96"]),
        pool["tick_spacing"],
        tuple(s["tick"] for s in states),
        True,
        True,
        False,
        D(1),
        D(0),
        D(0),
    )
    prices = {
        s: D(a["price_usd"]) if a["price_usd"] is not None else D(0)
        for s, a in value["assets"].items()
    }
    if not decision._pool_eligible(model, value, POLICY, prices):
        return None
    # Range centre is the oracle reference, as required for operator checkOp.
    reference = (
        prices[s0]
        / prices[s1]
        * D(10) ** (decision.DECIMALS[s1] - decision.DECIMALS[s0])
    )
    center = int(reference.ln() / D("1.0001").ln())
    band_model = replace(model, tick=center)
    reserve = D(0)
    # Alternatives only tighten the size ceiling. Range and every risk/depth
    # bound stay identical, including the independent mandate's canonical band.
    policy = (
        POLICY
        if max_position_usd is None
        else replace(
            POLICY, max_position_usd=min(POLICY.max_position_usd, max_position_usd)
        )
    )
    if len(value.get("_prior_positions", ())) == 1 and portfolio.eligible(pool, value):
        policy = replace(policy, min_position_usd=D(3))
    sized = _sizing(band_model, policy, value, reserve, pool["fee"])
    if sized is None:
        return None
    lo, hi = sized["lower"], sized["upper"]
    if not lo <= model.tick < hi:
        return None
    block = _pin(heads[-1])
    direction = s0 == "USDC"
    swap = sized["swap"]
    out = _quote(pool, state, direction, swap, block)
    min_out = (out * 999 + 999) // 1000
    risky = 1 if direction else 0
    if min_out < sized["amounts"][risky]:
        return None
    # Verify both directions at 10x the proposed size; TVL is not executable depth.
    factor = F(1) / F(POLICY.max_depth_fraction)
    _quote(pool, state, direction, _ceil(swap * factor), block, depth_probe=True)
    _quote(pool, state, not direction, _ceil(out * factor), block, depth_probe=True)
    checked = _view(
        shadow.ORACLE,
        shadow.CHECK,
        block,
        *pool["key"],
        int(direction),
        swap,
        sized["limit"],
        lo,
        hi,
    )[0]
    if not manager_read.boolean(checked):
        return None
    salt = int(
        oc.digest(
            b"goalsafe-entry-v1"
            + bytes.fromhex(heads[-1]["hash"][2:])
            + bytes.fromhex(manager[2:])
            + depth.abi(int(pool["pool_id"], 16), lo % 2**256, hi % 2**256)
        ),
        16,
    )
    leg = (
        int(pool["pool_id"], 16),
        salt,
        lo,
        hi,
        int(direction),
        swap,
        sized["limit"],
        min_out,
        *sized["amounts"],
        sized["min_l"],
    )
    calldata = shadow.encode(shadow.ALLOC, 32, 1, *leg)
    ret = rpc("eth_call", [{"from": operator, "to": manager, "data": calldata}, block])
    if ret != "0x":
        raise ValueError("unexpected allocate simulation return")
    rate, forecast = _range_forecast(
        manager, operator, pool, heads, states, (lo, hi), sized["min_l"], value
    )
    return {
        "fee_yield_per_day": str(rate),
        "market_snapshot": {
            "risk_left_usd": sized["risk_left_usd"],
            "tick": model.tick,
            "observed_ticks": list(model.observed_ticks),
            "observed_at": [int(h["timestamp"], 16) for h in heads],
            "fee": pool["fee"],
            "depth_usd": str(
                min(
                    D(_ceil(swap * factor)) * prices["USDC"] / 10**6,
                    D(_ceil(out * factor))
                    * prices[(s0, s1)[risky]]
                    / 10 ** decision.DECIMALS[(s0, s1)[risky]],
                )
            ),
        },
        "forecast_evidence": forecast,
        "calldata": calldata,
        "principal": sized["spend"],
        "reserve_usdc": str(reserve),
        "expected": {
            "salt": "0x" + format(salt, "064x"),
            "pool_id": pool["pool_id"],
            "tick_lower": lo,
            "tick_upper": hi,
            "min_liquidity": sized["min_l"],
            "max_liquidity": sized["max_l"],
            "usdc_delta_min": -sized["spend"],
            "usdc_delta_max": -swap,
        },
        "quote_out": out,
        "min_out": min_out,
        "simulation": "no_revert",
    }


def _prepare(manager, operator, head, now, started, live, options=False):
    block = _pin(head)
    if not _permissions(manager, operator, block):
        return _result("REVIEW", "unsafe_operator_permissions", head)
    if _view(manager, "priceOracle()", block)[0] != int(shadow.ORACLE, 16):
        return _result("REVIEW", "unexpected_oracle", head)

    def pinned(method, params):
        if method == "eth_getBlockByNumber" and params == ["safe", False]:
            return head.copy()
        if method in {"eth_getCode", "eth_getBalance", "eth_call"}:
            if params[-1] not in (head["number"], block):
                raise ValueError("unpinned snapshot request")
            params = [*params[:-1], block]
        return rpc(method, params)

    value = valuation.collect(manager, rpc=pinned)
    inv = inventory.collect(manager, rpc=pinned)
    if value["block_hash"] != inv["block_hash"] or inv["block_hash"] != head["hash"]:
        raise ValueError("snapshot mismatch")
    eth_usd = value["assets"]["ETH"]["price_usd"]
    if value["assets"]["ETH"]["oracle"]["usable"] is not True or eth_usd is None:
        return _result("HOLD", "unusable_eth_usd_for_caller_cost_gate", head)
    if value["status"] != "complete" or not value["sequencer"]["passes"]:
        return _result("HOLD", "incomplete_valuation", head, eth_usd=eth_usd)
    usdc = value["assets"]["USDC"]
    if usdc["oracle"]["usable"] is not True or abs(D(usdc["price_usd"]) - 1) > D(
        ".005"
    ):
        return _result("REVIEW", "usdc_peg_guard", head, eth_usd=eth_usd)
    portfolio.bind(value, inv)
    pools = _pools(manager, block)
    portfolio.allowlisted(value, pools)
    if not pools:
        return _result("HOLD", "no_primary_allowlisted_pool", head, eth_usd=eth_usd)
    if _view(depth.QUOTER, "poolManager()", block)[0] != int(depth.MANAGER, 16):
        raise ValueError("quoter manager mismatch")
    heads = _history(head)
    for start in range(int(heads[0]["number"], 16), int(head["number"], 16) + 1, 1000):
        logs = rpc(
            "eth_getLogs",
            [
                {
                    "address": manager,
                    "fromBlock": hex(start),
                    "toBlock": hex(min(start + 999, int(head["number"], 16))),
                    "topics": [],
                }
            ],
        )
        if not isinstance(logs, list):
            raise TypeError("missing cooldown evidence")
        if logs:
            return _result(
                "HOLD", "manager_activity_within_cooldown", head, eth_usd=eth_usd
            )
    # All pools use the largest observed excursion for the shared reserve target.
    histories = [[_state(pool, h) for h in heads] for pool in pools]
    for states in histories:
        portfolio.liquidity_history(states)
    reserve = D(0)
    # Planning is not backing assurance: the independent mandate still requires
    # fresh issuer PoR for any cbBTC exposure before either execution boundary.
    pools = [p for p in pools if portfolio.eligible(p, value)]
    candidates = []
    ordinary = None
    seen = set()
    # A bounded, nonexhaustive menu, not a basket or cumulative spending budget.
    # Retain the ordinary first feasible target as the top-level result.
    caps = (
        (None, POLICY.max_position_usd * D(".6"), POLICY.max_position_usd * D(".4"))
        if options
        else (None,)
    )
    for pool in sorted(
        pools, key=lambda p: (p["fee"], p["pair"] != "ETH/USDC", p["pool_id"])
    ):
        small_ceiling = None
        for index, cap in enumerate(caps):
            if small_ceiling is not None:
                # Sub-$10 second entries would otherwise repeat the same
                # risk-limited size at both fixed caps. Never widen a limit.
                cap = D(3) + (small_ceiling - D(3)) * (D(3 - index) / 3)
            try:
                candidate = _candidate(
                    manager,
                    operator,
                    pool,
                    heads,
                    value,
                    reserve,
                    max_position_usd=cap,
                )
            except (ValueError, ArithmeticError, requests.RequestException):
                candidate = None
            if options and index == 0 and candidate and len(value["_prior_positions"]) == 1:
                spend_usd = D(candidate["principal"]) * D(usdc["price_usd"]) / 10**6
                if D(3) < spend_usd <= POLICY.max_position_usd * D(".4"):
                    small_ceiling = spend_usd
            if candidate and candidate["calldata"] not in seen:
                candidates.append(candidate)
                seen.add(candidate["calldata"])
                if cap is None and ordinary is None:
                    ordinary = candidate
        if candidates and not options:
            break  # One target, never a multi-leg basket or summed budgets.
    for old in heads:
        if _header(int(old["number"], 16)) != old:
            raise ValueError("snapshot reorg")
    if (
        now - int(head["timestamp"], 16) + time.monotonic() - started
        > POLICY.max_age_seconds
    ):
        return _result("HOLD", "snapshot_expired_during_read", head, eth_usd=eth_usd)
    if not candidates:
        return _result(
            "HOLD",
            "no_verified_risk_depth_range_fit",
            head,
            eth_usd=eth_usd,
            reserve_usdc=str(reserve),
        )
    result = _result(
        "OPEN",
        "single_target_simulated_risk_fit_not_profit_forecast",
        head,
        eth_usd=eth_usd,
    )
    if ordinary is not None:
        # A smaller fit in an earlier pool must not replace the target returned
        # by ordinary prepare when a later pool has a valid default-size fit.
        candidates.remove(ordinary)
        candidates.insert(0, ordinary)
    result.update(candidates[0])
    if options:
        result["options"] = [
            _result(
                "OPEN", result["reason"], head, eth_usd=eth_usd, **deepcopy(candidate)
            )
            for candidate in candidates
        ]
    return result


def _read_prepare(manager, operator, *, now, live=False, options=False):
    """HOLD/REVIEW have no spend. OPEN needs separate caller admission/cost gates.

    now: explicit Unix seconds (int). Caller must persist hourly operation state
    and revalidate this hash and all expected bounds before any execution.
    principal: positive int raw USDC maximum, including swap AND mint, not USD.
    expected: salt, pool_id, tick_lower/upper, min/max_liquidity (ints), signed
    usdc_delta_min/max (ints). eth_usd is an oracle decimal string, never a forecast.
    Failure before a valid safe header uses block=0, hash=None. No raw RPC errors.
    """
    head = None
    started = time.monotonic()
    try:
        manager, operator = oc.address(manager), oc.address(operator)
        if (
            type(now) is not int
            or type(options) is not bool
            or now < 0
            or operator == oc.ZERO
            or manager in (oc.ZERO, inventory.IMPLEMENTATION)
        ):
            raise ValueError("invalid input")
        if int(rpc("eth_chainId", []), 16) != 8453:
            return _result("HOLD", "wrong_chain")
        candidate_head = rpc("eth_getBlockByNumber", ["safe", False])
        valuation._head_valid(candidate_head)
        head = candidate_head
        if not 0 <= now - int(head["timestamp"], 16) <= POLICY.max_age_seconds:
            return _result("HOLD", "stale_safe_block", head)
        with localcontext(Context(prec=200)):
            return _prepare(manager, operator, head, now, started, live, options)
    except (
        ValueError,
        KeyError,
        TypeError,
        ArithmeticError,
        requests.RequestException,
    ):
        return _result("HOLD", "public_read_failed_or_invalid_input", head)


def prepare(manager, operator, *, now, live=False, options=False):
    """Ordinary planner result; opt-in alternatives remain unauthorised proposals.

    options=True adds an 'options' list of full ordinary OPEN result dicts (no
    nested options), or [] on HOLD/REVIEW. For every eligible allowlisted primary
    pool, try the default $40 ceiling and tighter $24/$16 ceilings. For a
    second LP with a verified default spend of at most $10, instead split the
    slack above the $3 minimum into thirds for the two tighter ceilings. Recompute
    sizing, quotes, two-way depth, checkOp, atomic simulation and fee evidence for
    each alternative; reject locally and deduplicate identical calldata. The
    independent open_check requires the exact canonical oracle-centred range;
    alternate widths or centres are not permitted by that mandate. Snapshot
    observed_at contains epoch seconds in the same order as observed_ticks.
    Resource/risk constraints
    may yield fewer alternatives, including none. The menu is not exhaustive.

    Alternatives share one snapshot and reserve, not a cumulative allocation.
    Choose at most one; mandatory caller cost/risk/hourly/fee gates still apply.
    Size alternatives for one pool share a position salt: they are mutually
    exclusive proposals, never a sequence of executable independent positions.
    Without options, preserve the original first-feasible-pool behaviour/schema.
    With options, keep that ordinary target first when it exists; otherwise use
    the first verified smaller-size fit instead of the ordinary no-fit HOLD.
    """
    result = _read_prepare(manager, operator, now=now, live=live, options=options)
    if options is True:
        result.setdefault("options", [])
    return result


def main():
    """Read ONLY the two named public address files; no dotenv/config discovery."""
    root = Path(__file__).resolve().parent
    try:
        manager = oc.address((root / ".env.manager").read_text().strip())
        public = dict(
            line.split("=", 1)
            for line in (root / ".env.operator-address").read_text().splitlines()
            if line
        )
        if public["GOALSAFE_CHAIN_ID"] != "8453":
            raise ValueError("wrong chain")
        operator = oc.address(public["GOALSAFE_OPERATOR_ADDRESS"])
        result = prepare(manager, operator, now=int(time.time()))
    except (OSError, KeyError, ValueError):
        result = _result("HOLD", "public_address_input_failed")
    print(json.dumps(result, indent=2))
    return 0 if result["action"] == "OPEN" else 2


if __name__ == "__main__":
    raise SystemExit(main())
