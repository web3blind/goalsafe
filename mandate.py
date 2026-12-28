"""Independent, read-only OPEN veto for controller.run; never authorizes execution.

API: open_check(*, rpc, risk_report_provider) -> callback(candidate, *, manager,
operator, now) -> controller mandate dict. Both dependencies are mandatory. Invalid
or missing evidence raises ValueError (controller holds before signing). Provider
is explicitly trusted by the caller, NEVER supplied by the untrusted candidate.
It receives only manager/operator/block_hash/assets/now, and must return the
identity-bound, fresh report schema validated by _risk below. No automatic adapter
turns RiskGate's incomplete mainnet report into approval. Synthetic tests are NOT
mainnet evidence. Public RPC honesty and trusted provider competence remain trust
assumptions; safe blocks are not finality.

Public collection primitives are shared with entry via an isolated transport
namespace. Financial validation, range, reserve, quote, principal, liquidity and
poststate bounds below do NOT call prepare/_candidate/_sizing or copy candidate
expectations. Calldata is an untrusted proposal, checked against independent
state and policy. Costs, aggregate 0.001 ETH gas and durable hourly admission
remain controller/limits responsibilities; no withdrawals or live defaults here.
"""

import re
from copy import deepcopy
from decimal import Context, localcontext
from decimal import Decimal as D
from fractions import Fraction as F
from math import isqrt
from time import monotonic

import controller
import depth
import inventory
import oracle_check as oc
import portfolio
import reconciliation as rec
import shadow
import valuation


def service_check(*, rpc, risk_report_provider, service_evidence):
    """Independent CLAIM/no-swap RECENTER validator; no authority from history.

    Explicit trusted economics and stateful simulator are mandatory. The default
    public risk provider is NOT a source of fee forecasts or simulated poststate.
    """
    from service_mandate import check_factory

    validate = check_factory(
        rpc=rpc,
        risk_report_provider=risk_report_provider,
        service_evidence=service_evidence,
    )

    def check(candidate, *, manager, operator, now, history):
        try:
            return validate(
                candidate, manager=manager, operator=operator, now=now, history=history
            )
        except Exception as exc:  # noqa: BLE001 -- never propagate provider diagnostics
            raise ValueError(
                "service mandate rejected: " + type(exc).__name__
            ) from None

    return check


DECIMALS = {"ETH": 18, "USDC": 6, "cbBTC": 8}


def _require(condition, reason):
    if not condition:
        raise ValueError(reason)


def _validate_risk(report, *, manager, operator, block_hash, assets, now):
    _require(isinstance(report, dict), "trusted risk report required")
    for key, wanted in {
        "chain_id": 8453,
        "manager": manager,
        "operator": operator,
        "block_hash": block_hash,
        "assets": assets,
        "environment": "mainnet",
        "allowed": True,
        "complete": True,
        "critical": False,
    }.items():
        _require(
            type(report.get(key)) is type(wanted) and report[key] == wanted,
            "risk identity, coverage or veto mismatch",
        )
    checked, expires = report.get("checked_at"), report.get("expires_at")
    _require(
        type(checked) is int
        and type(expires) is int
        and 0 <= checked <= now <= expires
        and 0 < expires - checked <= 60,
        "risk report stale or invalid",
    )
    _require(
        isinstance(report.get("evidence_id"), str)
        and bool(report["evidence_id"].strip()),
        "risk evidence missing",
    )
    required = {"base_health", "eth_finality", "usdc_assurance", "security", "events"}
    if "cbBTC" in assets:
        required.add("cbbtc_backing_redemption")
    coverage = report.get("coverage")
    _require(
        isinstance(coverage, dict) and all(coverage.get(k) is True for k in required),
        "risk assurance coverage incomplete",
    )
    return checked, expires


def _risk(provider, *, manager, operator, head, symbols, now, cache=None):
    assets = sorted(set(symbols) | {"ETH"})  # ETH is also the gas budget asset.
    key = (head["hash"], tuple(assets), manager, operator)
    if cache is not None and key in cache:
        checked, expires, saved, source = cache[key]
        if checked <= now < expires:
            # Refuse the same denied scope without repeating the source burst.
            _require(saved is not None, "risk scope denied")
            # The selector reads provider.report, not the normalized mandate.
            if getattr(provider, "report", None) == source:
                return _validate_risk(
                    saved, manager=manager, operator=operator,
                    block_hash=head["hash"], assets=assets, now=now,
                )
        cache.pop(key)
    report = deepcopy(
        provider(
            manager=manager,
            operator=operator,
            block_hash=head["hash"],
            assets=tuple(assets),
            now=now,
        )
    )
    if cache is not None and isinstance(report, dict) and report.get("allowed") is False:
        cache[key] = (now, now + 60, None, None)
    checked, expires = _validate_risk(
        report, manager=manager, operator=operator,
        block_hash=head["hash"], assets=assets, now=now,
    )
    if cache is not None:
        cache[key] = (checked, expires, report, deepcopy(getattr(provider, "report", None)))
    return checked, expires


def _decode(candidate):
    data = candidate.get("calldata")
    selector = "0x" + oc.digest(rec.ALLOCATE.encode())[:8]
    _require(
        isinstance(data, str)
        and re.fullmatch(re.escape(selector) + "[0-9a-f]{832}", data) is not None,
        "canonical single allocate required",
    )
    words = [int(data[i : i + 64], 16) for i in range(10, len(data), 64)]
    _require(words[:2] == [32, 1], "one static leg required")
    leg = dict(zip(rec.LEG_FIELDS, words[2:]))
    for key in ("pool_id", "salt"):
        leg[key] = "0x" + format(leg[key], "064x")
    for key in ("tick_lower", "tick_upper"):
        raw = leg[key]
        leg[key] = inventory.narrow_signed(raw, 24)
        _require(raw == leg[key] % 2**256, "noncanonical signed tick")
    _require(leg["zero_for_one"] in (0, 1), "invalid direction")
    leg["zero_for_one"] = bool(leg["zero_for_one"])
    position = {k: leg[k] for k in ("pool_id", "salt", "tick_lower", "tick_upper")}
    position.update(liquidity_min=leg["min_liquidity"], liquidity_max=2**128 - 1)
    rec._approved_allocate(data, leg, position)  # ABI and integer domain validation.
    return leg


def _ceil(value):
    return -(-value.numerator // value.denominator)


def _liquidity_bounds(amounts, lower, upper, sqrt, dollars):
    """Independent endpoint floor and global convex-value upper bound on mint L."""
    a, b, q = (
        valuation.sqrt_at_tick(lower),
        valuation.sqrt_at_tick(upper),
        valuation.Q96,
    )
    pmin = (sqrt * 999501 + 999999) // 1000000
    pmax = sqrt * 1000499 // 1000000
    _require(a < pmin <= sqrt <= pmax < b, "unsafe mint price interval")
    floor = min(
        min(amounts[0] * p * b // q // (b - p), amounts[1] * q // (p - a))
        for p in (pmin, pmax)
    )
    product, scale = dollars[0] * dollars[1], 2**192
    root_floor = F(
        isqrt(product.numerator * product.denominator * scale**2),
        product.denominator * scale,
    )
    minimum_value = 2 * root_floor - dollars[0] * F(q, b) - dollars[1] * F(a, q)
    _require(minimum_value > 0, "invalid range valuation")
    ceiling = int(sum(x * y for x, y in zip(amounts, dollars)) / minimum_value) + 1
    _require(0 < floor <= ceiling < 2**128, "invalid liquidity interval")
    return floor, ceiling, pmin, pmax


def _amount_liquidity_ceiling(amounts, lower, upper):
    """Price-independent maximum: the two token constraints cross only once.

    This is an upper bound (not an exact expected mint). Keeping it separate
    from the oracle-value bound avoids vetoes caused only by that bound getting
    looser after an oracle update, while the approved token ceilings stay fixed.
    """
    a, b, q = (
        valuation.sqrt_at_tick(lower),
        valuation.sqrt_at_tick(upper),
        valuation.Q96,
    )

    def sides(p):
        return amounts[0] * p * b // (q * (b - p)), amounts[1] * q // (p - a)

    low, high = a + 1, b - 1
    while low < high:
        mid = (low + high) // 2
        x, y = sides(mid)
        if x < y:
            low = mid + 1
        else:
            high = mid
    return max(min(sides(p)) for p in (max(a + 1, low - 1), low))


def _quote(rpc, pool, state, direction, amount, pin, *, refresh=False, depth_probe=False):
    out, _ = oc.words(
        rpc(
            "eth_call",
            [
                {"to": depth.QUOTER, "data": depth.quote_data(pool, direction, amount)},
                pin,
            ],
        ),
        2,
    )
    # Compare exact rational fee-adjusted spot; do not trust candidate quote_out.
    rate = F(int(state["sqrt_price_x96"]) ** 2, 2**192)
    if not direction:
        rate = 1 / rate
    ideal = amount * rate * F(1000000 - pool["fee"], 1000000)
    if refresh:
        _require(out <= _ceil(ideal), "quoter exceeds marginal output bound")
    _require(
        out > 0 and F(997 if depth_probe else 999, 1000) <= F(out, 1) / ideal <= F(100001, 100000),
        "quoter depth or price evidence unsafe",
    )
    return out


def _snapshot(read, rpc, manager, operator, head):
    pin = {"blockHash": head["hash"], "requireCanonical": True}

    def pinned(method, params):
        if method == "eth_getBlockByNumber" and params == ["safe", False]:
            return head.copy()
        if method in {"eth_getCode", "eth_getBalance", "eth_call"}:
            _require(params[-1] in (head["number"], pin), "unpinned valuation read")
            params = [*params[:-1], pin.copy()]
        return rpc(method, params)

    _require(read._permissions(manager, operator, pin), "unsafe manager permissions")
    _require(
        read._view(manager, "priceOracle()", pin)[0] == int(shadow.ORACLE, 16),
        "unexpected price oracle",
    )
    value = valuation.collect(manager, rpc=pinned)
    inv = inventory.collect(manager, rpc=pinned)
    _require(
        value["block_hash"] == inv["block_hash"] == head["hash"]
        and value["status"] == "complete"
        and value["sequencer"]["passes"] is True
        and value["open_position_count"] == inv["open_position_count"],
        "incomplete portfolio snapshot",
    )
    portfolio.bind(value, inv)
    _require(
        value["assets"]["ETH"]["oracle"]["usable"] is True, "gas valuation unavailable"
    )
    stable = value["assets"]["USDC"]
    _require(
        stable["oracle"]["usable"] is True
        and abs(D(stable["price_usd"]) - 1) <= D(".005"),
        "USDC peg guard",
    )
    _require(
        read._view(depth.QUOTER, "poolManager()", pin)[0] == int(depth.MANAGER, 16),
        "quoter identity mismatch",
    )
    return value, pin


def _history_evidence(read, rpc, manager, head, pools):
    heads = read._history(head)
    # Complete manager log coverage, not candidate's simulation/cooldown claim.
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
        _require(
            isinstance(logs, list) and not logs, "missing or nonquiet hourly events"
        )
    states = {pool["pool_id"]: [read._state(pool, h) for h in heads] for pool in pools}
    for samples in states.values():
        portfolio.liquidity_history(samples)
    move = max(
        D("1.0001") ** (max(s["tick"] for s in rows) - min(s["tick"] for s in rows)) - 1
        for rows in states.values()
    )
    return heads, states, move


def _financial(
    read, rpc, manager, head, pool, states, value, reserve, leg, pin, *, refresh=False
):
    symbols = pool["pair"].split("/")
    stable, risky = symbols.index("USDC"), 1 - symbols.index("USDC")
    prices = [D(value["assets"][s]["price_usd"]) for s in symbols]
    _require(
        all(
            p > 0 and value["assets"][s]["oracle"]["usable"] is True
            for p, s in zip(prices, symbols)
        ),
        "pool oracle unavailable",
    )
    dollars = [F(p) / 10 ** DECIMALS[s] for p, s in zip(prices, symbols)]
    state, q = states[-1], valuation.Q96
    _require(portfolio.eligible(pool, value), "duplicate or exhausted primary LP")
    sqrt = int(state["sqrt_price_x96"])
    reference = (
        prices[0] / prices[1] * D(10) ** (DECIMALS[symbols[1]] - DECIMALS[symbols[0]])
    )
    _require(
        abs((D(sqrt) / q) ** 2 / reference - 1) <= D(".01"), "spot oracle deviation"
    )
    center = int(reference.ln() / D("1.0001").ln())
    ticks = [s["tick"] for s in states]
    half, step = max(600, 2 * (max(ticks) - min(ticks))), pool["tick_spacing"]
    if refresh:
        # Revalidate the approved range, never derive a replacement range/salt
        # from a new head. The oracle's checkOp below also checks this exact leg.
        lower, upper = leg["tick_lower"], leg["tick_upper"]
    else:
        lower, upper = (
            (center - half) // step * step,
            ((center + half) // step + 1) * step,
        )
    _require(
        half <= 5000
        and max(center - lower, upper - center) <= 5000
        and -887272 <= lower <= state["tick"] < upper <= 887272,
        "unsafe observed range",
    )
    _require(
        (leg["tick_lower"], leg["tick_upper"]) == (lower, upper)
        and leg["zero_for_one"] == (stable == 0),
        "range or funding direction mismatch",
    )
    salt = leg["salt"]
    if not refresh:
        expected_salt = "0x" + oc.digest(
            b"goalsafe-entry-v1"
            + bytes.fromhex(head["hash"][2:])
            + bytes.fromhex(manager[2:])
            + depth.abi(int(pool["pool_id"], 16), lower % 2**256, upper % 2**256)
        )
        _require(salt == expected_salt, "unexpected position salt")
    amounts = (leg["amount0_desired"], leg["amount1_desired"])
    swap = leg["swap_amount_in"]
    spend = swap + amounts[stable]
    free = int(value["assets"]["USDC"]["free_raw"])
    lp_value = sum(x * y for x, y in zip(amounts, dollars))
    _require(
        0 < spend <= 50_000_000
        and spend * dollars[stable] <= 40
        and (F(3) if len(value["_prior_positions"]) == 1 else F(5)) <= lp_value <= 40
        and lp_value + F(portfolio.lp(value)) <= 50
        and free - spend >= _ceil(F(reserve) * 10**6),
        "principal, LP or protected reserve bound",
    )
    floor, ceiling, pmin, pmax = _liquidity_bounds(amounts, lower, upper, sqrt, dollars)
    if refresh:
        limit = leg["swap_price_limit"]
        a, b = valuation.sqrt_at_tick(lower), valuation.sqrt_at_tick(upper)
        _require(
            a < limit < sqrt if stable == 0 else sqrt < limit < b,
            "approved swap limit no longer executable",
        )
        # Swap and mint are atomic in this same pool. Successful swap price
        # stays between pinned spot and the unchanged signed directional limit.
        pmin, pmax = min(sqrt, limit), max(sqrt, limit)
        # A successful execution enforces the signed minL. It is not required
        # to equal a newly computed conservative endpoint floor.
        floor = leg["min_liquidity"]
        ceiling = min(ceiling, _amount_liquidity_ceiling(amounts, lower, upper))
        _require(0 < floor <= ceiling, "approved mint liquidity unavailable")
    else:
        _require(
            leg["min_liquidity"] == floor
            and leg["swap_price_limit"] == (pmin if stable == 0 else pmax),
            "liquidity floor or swap limit mismatch",
        )
    out = _quote(rpc, pool, state, stable == 0, swap, pin, refresh=refresh)
    min_out = (out * 999 + 999) // 1000
    _require(
        (out >= leg["min_amount_out"] if refresh else leg["min_amount_out"] == min_out)
        and leg["min_amount_out"] >= amounts[risky],
        "quote cannot fund bounded mint",
    )
    _quote(rpc, pool, state, stable == 0, swap * 10, pin, refresh=refresh, depth_probe=True)
    _quote(rpc, pool, state, stable != 0, out * 10, pin, refresh=refresh, depth_probe=True)
    # Marked principal plus the bounded unspent swap output. No accrued fees assumed.
    a, b = valuation.sqrt_at_tick(lower), valuation.sqrt_at_tick(upper)
    spot_rate = F(sqrt**2, q**2) if stable == 0 else F(q**2, sqrt**2)
    # v4-core v4.0.0 SwapMath.computeSwapStep / SqrtPriceMath: exact-input
    # steps round input/fees up and output down. Price moves only against the
    # trader, including across ticks (Pool.swap); liquidity changes cannot raise
    # the starting marginal output rate. Thus sum(out) <= net input * spot.
    # _pools rejects hooks/dynamic fees and _state binds slot0 LP fee to the key;
    # a nonnegative protocol fee only reduces output further. Keep the original
    # approval's padding, but use the proved ceiling for refresh containment.
    maximum_out = _ceil(
        swap * spot_rate * F(1000000 - pool["fee"], 1000000)
        * (1 if refresh else F(1001, 1000))
    )
    consumed = min(
        (
            _ceil(F(floor * q * (b - p), b * p))
            if risky == 0
            else _ceil(F(floor * (p - a), q))
        )
        for p in (pmin, pmax)
    )
    leftover = max(0, maximum_out - consumed)
    _require(
        lp_value + leftover * dollars[risky] <= portfolio.free_budget(value),
        "shared capital budget",
    )
    checked = read._view(
        shadow.ORACLE,
        shadow.CHECK,
        pin,
        *pool["key"],
        int(stable == 0),
        swap,
        leg["swap_price_limit"],
        lower,
        upper,
    )[0]
    _require(checked == 1, "oracle checkOp rejected")
    bounds = {
        asset: [int(value["assets"][symbol]["free_raw"])] * 2
        for symbol, asset in valuation.TOKENS.items()
        if asset in rec.CORE_ASSETS
    }
    # USDT has no startup spend path. The risky token may retain bounded swap dust.
    risky_asset = valuation.TOKENS[symbols[risky]]
    bounds[risky_asset][1] += leftover
    position = {
        "pool_id": pool["pool_id"],
        "salt": salt,
        "tick_lower": lower,
        "tick_upper": upper,
        "liquidity_min": floor,
        "liquidity_max": ceiling,
    }
    return position, [-spend, -swap], bounds, spend


def recheck(*, rpc, read, manager, operator, head, pools, approved):
    """Independently veto the SAME approved leg at a refreshed canonical pin.

    No risk reapproval, replanning, bound widening, or new transaction is made.
    Original reconciliation intervals remain authoritative after broadcast.
    """
    with localcontext(Context(prec=200)):
        value, pin = _snapshot(read, rpc, manager, operator, head)
        rec._unchanged_positions(approved["prior_positions"], value["_prior_positions"])
        portfolio.allowlisted(value, pools)
        heads, states, move = _history_evidence(read, rpc, manager, head, pools)
        reserve = _reserve(value, move)
        pool = next(
            p for p in pools if p["pool_id"] == approved["approved_leg"]["pool_id"]
        )
        position, delta, balances, _ = _financial(
            read,
            rpc,
            manager,
            head,
            pool,
            states[pool["pool_id"]],
            value,
            reserve,
            approved["approved_leg"],
            pin,
            refresh=True,
        )
        original = approved["expected_position"]
        _require(
            all(
                position[k] == original[k]
                for k in ("pool_id", "salt", "tick_lower", "tick_upper")
            ),
            "approved position changed",
        )
        _within(
            [position["liquidity_min"], position["liquidity_max"]],
            [original["liquidity_min"], original["liquidity_max"]],
        )
        _within(delta, approved["expected_usdc_delta"])
        for asset, interval in balances.items():
            _within(interval, approved["expected_asset_balances"][asset])
        free = int(value["assets"]["USDC"]["free_raw"])
        _require(
            free + delta[0]
            >= _ceil(F(max(reserve, D(approved["reserve_usdc"]))) * 10**6),
            "original protected reserve unavailable",
        )
        for old in heads:
            current = read._header(int(old["number"], 16))
            _require(
                all(current[k] == old[k] for k in ("number", "hash", "timestamp")),
                "historical reorg",
            )


def _within(current, approved):
    _require(
        approved[0] <= current[0] <= current[1] <= approved[1],
        "refreshed outcome exceeds original bounds",
    )


def _reserve(value, move):
    """bounded portfolio: no mandatory idle-USDC allocation."""
    return D(0)


def open_check(*, rpc, risk_report_provider):
    """Build mandatory trusted-provider callback; raises on rejection, no defaults.

    Provider report requires chain_id/manager/operator/block_hash/assets,
    environment='mainnet', allowed=True, complete=True, critical=False,
    checked_at/expires_at (integer Unix seconds; <=60s window), nonempty evidence_id,
    coverage booleans base_health/eth_finality/usdc_assurance/security/events and,
    for cbBTC, cbbtc_backing_redemption. Caller authenticates provider out of band.
    """
    _require(
        callable(rpc) and callable(risk_report_provider),
        "explicit RPC and trusted provider required",
    )

    def readonly(method, params):
        _require(
            method
            in {
                "eth_chainId",
                "eth_getBlockByNumber",
                "eth_call",
                "eth_getCode",
                "eth_getBalance",
                "eth_getLogs",
            },
            "non-read RPC prohibited",
        )
        return rpc(method, params)

    read = controller._planner(readonly)
    reports = {}

    def check(candidate, *, manager, operator, now):
        try:
            with localcontext(Context(prec=200)):
                return _check(
                    read,
                    readonly,
                    risk_report_provider,
                    deepcopy(candidate),
                    manager,
                    operator,
                    now,
                    reports,
                )
        except Exception as exc:  # noqa: BLE001 -- injected public evidence must fail closed
            # Untrusted RPC/provider failures are vetoes; do not leak upstream payloads.
            raise ValueError("OPEN mandate rejected: " + type(exc).__name__) from None

    return check


def _check(read, rpc, provider, candidate, manager, operator, now, risk_cache=None):
    started = monotonic()
    manager, operator = oc.address(manager), oc.address(operator)
    _require(
        type(now) is int
        and now >= 0
        and manager != operator
        and manager not in (oc.ZERO, inventory.IMPLEMENTATION)
        and operator != oc.ZERO,
        "explicit clone/operator/time required",
    )
    _require(
        candidate["action"] == "OPEN" and int(rpc("eth_chainId", []), 16) == 8453,
        "Base OPEN only",
    )
    head = rpc("eth_getBlockByNumber", ["safe", False])
    valuation._head_valid(head)
    _require(
        0 <= now - int(head["timestamp"], 16) <= 300
        and type(candidate["block"]) is int
        and candidate["block"] == int(head["number"], 16)
        and candidate["block_hash"] == head["hash"],
        "stale or mismatched safe pin",
    )
    leg = _decode(candidate)
    pools = read._pools(manager, {"blockHash": head["hash"], "requireCanonical": True})
    _require(bool(pools), "no primary allowlisted pools")
    pool = next(p for p in pools if p["pool_id"] == leg["pool_id"])
    value, pin = _snapshot(read, rpc, manager, operator, head)
    symbols = set(pool["pair"].split("/"))
    portfolio.allowlisted(value, pools)
    if any(p["currency1"] == valuation.TOKENS["cbBTC"] for p in value["_prior_positions"]) or int(value["assets"]["cbBTC"]["free_raw"]):
        symbols.add("cbBTC")
    checked, expires = _risk(
        provider,
        manager=manager,
        operator=operator,
        head=head,
        symbols=symbols,
        now=now,
        cache=risk_cache,
    )
    heads, states, move = _history_evidence(read, rpc, manager, head, pools)
    reserve = _reserve(value, move)
    position, delta, balances, spend = _financial(
        read,
        rpc,
        manager,
        head,
        pool,
        states[pool["pool_id"]],
        value,
        reserve,
        leg,
        pin,
    )
    _require(
        type(candidate["principal"]) is int and candidate["principal"] == spend,
        "claimed principal mismatch",
    )
    expected = {k: position[k] for k in ("pool_id", "salt", "tick_lower", "tick_upper")}
    expected.update(
        min_liquidity=position["liquidity_min"],
        max_liquidity=position["liquidity_max"],
        usdc_delta_min=delta[0],
        usdc_delta_max=delta[1],
    )
    _require(
        candidate["expected"] == expected
        and D(candidate["reserve_usdc"]) == reserve
        and D(candidate["eth_usd"]) == D(value["assets"]["ETH"]["price_usd"]),
        "claimed financial evidence mismatch",
    )
    _require(
        rpc(
            "eth_call",
            [{"from": operator, "to": manager, "data": candidate["calldata"]}, pin],
        )
        == "0x",
        "simulation failed",
    )
    for old in heads:
        _require(read._header(int(old["number"], 16)) == old, "historical reorg")
    _require(
        rpc("eth_getBlockByNumber", ["safe", False]) == head, "safe snapshot changed"
    )
    elapsed = monotonic() - started
    _require(
        0 <= elapsed
        and now + elapsed <= expires
        and now + elapsed - int(head["timestamp"], 16) <= 300,
        "risk or financial snapshot expired during reads",
    )
    return {
        "chain_id": 8453,
        "manager": manager,
        "operator": operator,
        "action": "OPEN",
        "block_hash": head["hash"],
        "checked_at": checked,
        "expires_at": expires,
        "complete": True,
        "critical": False,
        "approved_leg": leg,
        "expected_position": position,
        "prior_positions": deepcopy(value["_prior_positions"]),
        "expected_usdc_delta": delta,
        "expected_asset_balances": balances,
        "reserve_usdc": str(reserve),
    }
