"""Event-triggered AI decision gate: strict bool permit, durable log, fail closed."""

import json
import math
import secrets
import sqlite3
from copy import deepcopy
from decimal import Decimal
from itertools import pairwise

import outcome
import planning_menu
from ai_client import TIMEOUT, ProviderFailure, selection_menu

# Persist only this vocabulary, never exception strings or provider output.
PROVIDER_FAILURES = frozenset((
    "http_auth", "http_quota", "http_rate", "http_request", "http_server",
    "http_other", "model", "finish", "envelope", "oversize", "timeout", "transport",
))
FAILURE_STAGES = frozenset((
    "interrupted", "json", "schema", "nonce", "reason", "index", "age",
    "mandate", "mutation", "timeout", "unknown",
)) | {"provider_" + category for category in PROVIDER_FAILURES if category != "timeout"}


class _ReplyFailure(ValueError):
    def __init__(self, stage):
        self.stage = stage
        super().__init__(stage)


def _failure_stage(error):
    if isinstance(error, _ReplyFailure) and error.stage in FAILURE_STAGES:
        return error.stage
    if isinstance(error, TimeoutError):
        return "timeout"
    if isinstance(error, ProviderFailure):
        category = error.category
        if type(category) is str and category in PROVIDER_FAILURES:
            return "timeout" if category == "timeout" else "provider_" + category
    return "unknown"


def _failed_attempt(db, attempt, error):
    """Rollback incomplete updates, retaining the already committed quota row."""
    try:
        db.rollback()
        if attempt is not None:
            nonce, features = attempt
            logged = dict(features, failure_stage=_failure_stage(error))
            db.execute(
                "UPDATE ai_decisions SET features=? WHERE nonce=? "
                "AND choice='HOLD' AND reason='ERROR' AND allowed=0",
                (_canon(logged), nonce),
            )
            _commit(db)
    except sqlite3.Error:
        # If diagnostics cannot be saved, the durable 'interrupted' row remains.
        try:
            db.rollback()
        except sqlite3.Error:
            pass


def _reply(raw, nonce, *, selector=False, options=None):
    if not isinstance(raw, str) or len(raw) > MAX_REPLY:
        raise _ReplyFailure("schema")
    try:
        data = _strict_loads(raw)
    except ValueError:
        raise _ReplyFailure("json") from None
    keys = {"nonce", "choice", "reason"}
    if not isinstance(data, dict) or set(data) != keys:
        raise _ReplyFailure("schema")
    if type(data["nonce"]) is not str or data["nonce"] != nonce:
        raise _ReplyFailure("nonce")
    choice, reason = data["choice"], data["reason"]
    index = None
    if selector:
        menu = selection_menu(options)
        if type(choice) is not str or (choice != "HOLD" and choice not in menu):
            raise _ReplyFailure("index")
        if choice != "HOLD":
            choice, index = menu[choice]
    if (type(choice) is not str or type(reason) is not str
            or (not selector and choice == "TOPUP")
            or choice not in CHOICES or reason not in REASONS
            or choice not in REASONS[reason]):
        raise _ReplyFailure("reason")
    # Resolve action and original index together, only from an exact menu token.
    return dict(data, choice=choice, index=index) if selector else data

HOUR = 3600
DAY = 86400
DEDUP = 6 * HOUR
MAX_PER_HOUR = 1
MAX_PER_DAY = 4
MAX_PROMPT = 8192
MAX_SELECTOR_PROMPT = 32768
MAX_OPTIONS = 12
MAX_REPLY = 4096
MAX_AGE = 8

CHOICES = ("HOLD", "OPEN", "CLAIM", "RECENTER", "TOPUP")

REASONS = {
    "RISK_OK": ("OPEN", "CLAIM", "RECENTER", "TOPUP"),
    "RISK_HIGH": ("HOLD",),
    "RISK_UNKNOWN": ("HOLD",),
    "ECONOMICS_BAD": ("HOLD",),
    "ECONOMICS_OK": ("OPEN", "CLAIM", "RECENTER", "TOPUP"),
    "MARKET_UNSTABLE": ("HOLD",),
    "MARKET_CALM": ("OPEN", "CLAIM", "RECENTER", "TOPUP"),
    "MANDATE_STALE": ("HOLD",),
    "MANDATE_INCOMPLETE": ("HOLD",),
    "ERROR": ("HOLD",),
}

RU = {
    "RISK_OK": "По оценке ИИ риск приемлем.",
    "RISK_HIGH": "Риск высокий, удержание.",
    "RISK_UNKNOWN": "Риск неизвестен, удержание.",
    "ECONOMICS_BAD": "ИИ счёл выгоду недостаточной. Это не расчёт убытка.",
    "ECONOMICS_OK": "Экономика приемлема.",
    "MARKET_UNSTABLE": "Рынок нестабилен, удержание.",
    "MARKET_CALM": "Рынок спокоен.",
    "MANDATE_STALE": "Мандат устарел, удержание.",
    "MANDATE_INCOMPLETE": "Мандат неполон, удержание.",
    "ERROR": "Ошибка ИИ, удержание.",
}

PAIRS = (("ETH", "USDC"), ("USDC", "cbBTC"))


def _schema(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS ai_decisions ("
        "id INTEGER PRIMARY KEY, created INTEGER NOT NULL, nonce TEXT NOT NULL UNIQUE, "
        "features TEXT NOT NULL, choice TEXT NOT NULL, reason TEXT NOT NULL, "
        "allowed INTEGER NOT NULL) STRICT"
    )


def _num(x, lo, hi, *, precise=False):
    if isinstance(x, bool) or not isinstance(x, (int, float, str)):
        return None
    try:
        v = float(x)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(v) or v < lo or v > hi:
        return None
    if v == 0 and Decimal(str(x)) != 0:
        return None
    if precise:
        return v
    rounded = round(v, 6)
    return v if v != 0 and rounded == 0 else rounded


def _int(x, lo, hi):
    if isinstance(x, bool) or not isinstance(x, int):
        return None
    if x < lo or x > hi:
        return None
    return x


def _field(obj, key, default=None):
    return (
        obj.get(key, default) if isinstance(obj, dict) else getattr(obj, key, default)
    )


def _features(candidate, value, mandate, pools, report):
    if report is not None and report.get("allowed") is not True:
        raise ValueError("risk")
    report = report or {}
    action = candidate["action"]
    market = {}
    exp = candidate["expected" if action == "OPEN" else "expected_postconditions"]
    pool_id = exp.get("pool_id")
    if pool_id is None:
        (pos,) = [r for r in value["positions"] if r["salt"] == exp["salt"]]
        pool_id = pos["pool_id"]
    (p,) = [x for x in pools if _field(x, "pool_id") == pool_id]
    snapshot = candidate.get("market_snapshot") if action == "OPEN" else None
    if isinstance(snapshot, dict):
        # Typed pools can lack observation fields retained by the OPEN proposal.
        p = {
            key: _field(p, key, snapshot.get(key))
            for key in (
                "pair",
                "token0",
                "token1",
                "depth_usd",
                "fee_yield_per_day",
                "observed_ticks",
                "observed_at",
                "fee",
                "tick",
            )
        }
        for key in ("tick", "observed_ticks", "depth_usd", "fee"):
            if p[key] is None or (key == "observed_ticks" and not p[key]):
                p[key] = snapshot.get(key)
        if snapshot.get("observed_ticks"):
            p["observed_ticks"] = snapshot["observed_ticks"]
            p["observed_at"] = snapshot.get("observed_at")
    pair = _field(p, "pair") or f"{_field(p, 'token0')}/{_field(p, 'token1')}"
    ticks = _field(p, "observed_ticks", ())
    market.update(
        depth_usd=_num(str(_field(p, "depth_usd")), 0, 1e15),
        fee_yield_per_day=_num(
            str(candidate.get("fee_yield_per_day", _field(p, "fee_yield_per_day"))),
            0,
            1,
            precise=True,
        ),
        excursion_ticks=_int(max(ticks) - min(ticks), 0, 2000000) if ticks else None,
        fee_ppm=_int(_field(p, "fee"), 0, 1000000),
    )
    if pair not in ("ETH/USDC", "USDC/cbBTC"):
        raise ValueError("pair")
    market["pair"] = pair
    market["current_tick"] = _int(_field(p, "tick"), -887272, 887272)
    market["tick_history"] = _tick_history(ticks, _field(p, "observed_at"))
    if action == "CLAIM":
        # Claiming retains the position, including an out-of-range band.
        for key in ("tick_lower", "tick_upper"):
            if key not in exp:
                positions = [r for r in value["positions"] if r["salt"] == exp["salt"]]
                if positions and key in positions[0]:
                    market[key] = _int(positions[0][key], -887272, 887272)
    if "tick_upper" in exp:
        market["tick_lower"] = _int(exp["tick_lower"], -887272, 887272)
        market["tick_upper"] = _int(exp["tick_upper"], -887272, 887272)
        market["width_ticks"] = _int(exp["tick_upper"] - exp["tick_lower"], 1, 2000000)
    market["eth_price_usd"] = _num(str(value["assets"]["ETH"]["price_usd"]), 0, 1e12)
    if action == "OPEN":
        codes = candidate.get("forecast_evidence", {}).get("reason_codes", ())
        if any(code != "SERVICE_FORECAST_NO_NET_GROWTH" for code in codes):
            market["fee_yield_per_day"] = None
    risk = {
        "mandate_complete": True,
        "status_sources_complete": report.get("status_sources_complete")
        if type(report.get("status_sources_complete")) is bool else None,
        "ignored_events": len(report["ignored_event_ids"]) if "ignored_event_ids" in report else None,
        **({"fundamentals": _fundamentals(report)}
           if report.get("environment") == "mainnet" and not _legacy_report(report) else {}),
    }
    economics = {
        "cost_upper_usd": _num(
            mandate.get("total_cost_upper_usd"), 0, 1000, precise=True
        )
    }
    if action == "OPEN":
        economics["cost_scope"] = "gas_only"
    if action == "TOPUP":
        from decimal import ROUND_DOWN, ROUND_UP
        econ = candidate["economics"]
        if (econ["incumbent_carry_counted_usd"] != "0" or econ["forecast_not_earnings"] is not True
                or "allocation" not in candidate):
            raise ValueError("topup basis")
        extra, estimate, bound = (Decimal(str(x)) for x in (
            econ["incremental_forecast_usd"], econ["cost_upper_usd"], mandate["total_cost_upper_usd"]))
        if not (0 < estimate <= Decimal('.01') and 0 < bound <= Decimal('.01') and 0 < extra <= 1000):
            raise ValueError("topup economics")
        unit = Decimal('0.00000001')
        low = extra.quantize(unit, rounding=ROUND_DOWN)
        high = max(estimate, bound).quantize(unit, rounding=ROUND_UP)
        if low <= high:
            raise ValueError('topup benefit')
        market.pop('fee_yield_per_day', None)
        economics = {'cost_upper_usd': str(high), 'incremental_forecast_usd': str(low)}
    if action == "CLAIM":
        from decimal import ROUND_DOWN, ROUND_UP

        market.pop("fee_yield_per_day")
        fees = Decimal(str(mandate["claim_min_usd"]))
        cost = Decimal(str(mandate["total_cost_upper_usd"]))
        if not 0 < cost < fees <= 1000:
            raise ValueError("claim amounts")
        unit = Decimal("0.00000001")
        low = fees.quantize(unit, rounding=ROUND_DOWN)
        high = cost.quantize(unit, rounding=ROUND_UP)
        if low <= high:
            raise ValueError("claim precision")
        economics = {
            "claim_min_usd": str(low),
            "cost_upper_usd": str(high),
            "net_min_usd": str(low - high),
        }
    return {
        "action": action,
        "market": market,
        "economics": economics,
        "risk": risk,
    }


def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _strict_loads(text):
    def no_dup(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out

    return json.loads(text, object_pairs_hook=no_dup)


def _log(db, now, nonce, features, choice, reason, allowed):
    db.execute(
        "INSERT INTO ai_decisions(created,nonce,features,choice,reason,allowed) "
        "VALUES(?,?,?,?,?,?)",
        (now, nonce, _canon(features), choice, reason, int(allowed)),
    )


def _counts(db, now):
    hour = db.execute(
        "SELECT count(*) FROM ai_decisions WHERE created > ?", (now - HOUR,)
    ).fetchone()[0]
    day = db.execute(
        "SELECT count(*) FROM ai_decisions WHERE created > ?", (now - DAY,)
    ).fetchone()[0]
    return hour, day


def _vote_key(features):
    # Optional OPEN preview availability must not reset the paid-call cooldown.
    if not isinstance(features.get("portfolio"), dict):
        return features
    portfolio = dict(features["portfolio"])
    features = {k: v for k, v in features.items() if k != "as_of"}
    portfolio.pop("claim_risk_usd", None)
    if "options" in features:
        options = deepcopy(features["options"])
        for option in options:
            option.pop("validity", None)
            proof = option.get("risk", {}).get("fundamentals")
            if isinstance(proof, dict):
                proof.pop("evaluated_at", None)
                proof.pop("fetched_at", None)
        features = dict(features, options=options)
    if ("claim_sim_usd" in portfolio and features.get("options")
            and all(o.get("action") == "OPEN" for o in features["options"])):
        portfolio.pop("claim_sim_usd")
        portfolio["unclaimed_fees_usd"] = None
    return dict(features, portfolio=portfolio)


def _dedup(db, now, features):
    key = _vote_key(features)
    for (text,) in db.execute(
        "SELECT features FROM ai_decisions WHERE created > ?", (now - DEDUP,)
    ):
        previous = _strict_loads(text)
        previous.pop("selected_index", None)
        previous.pop("failure_stage", None)
        if _vote_key(previous) == key:
            return True
    return False


def _nonce_used(db, nonce):
    return (
        db.execute("SELECT 1 FROM ai_decisions WHERE nonce=?", (nonce,)).fetchone()
        is not None
    )


def _mandate_ok(mandate, now, *, research_only=False):
    if not isinstance(mandate, dict):
        return False
    if mandate.get("complete") is not True or mandate.get("critical") is not False:
        return False
    import capped_recenter

    if research_only:
        native = ('execution_authorized' not in mandate and 'execution_blocker' not in mandate)
        unsigned = (mandate.get('execution_authorized') is False
                    and mandate.get('execution_blocker') == capped_recenter.BLOCKER)
        if not (capped_recenter.is_call(mandate.get('calldata')) and (native or unsigned)):
            return False
    elif mandate.get("execution_authorized") is False:
        return False
    exp = mandate.get("expires_at")
    return not (type(exp) is not int or exp <= now)


def _commit(db):
    if db.in_transaction:
        db.commit()


def permit(db, candidate, value, mandate, advisor, clock, *, pools=(), report=None):
    """Strict bool: True only for a fresh, bound, logged AI approval."""
    attempt = None
    try:
        if not isinstance(db, sqlite3.Connection) or db.in_transaction:
            return False
        if not callable(advisor) or not callable(clock):
            return False
        if not isinstance(candidate, dict) or not isinstance(value, dict):
            return False
        now = clock()
        if type(now) is not int or now < 0:
            return False
        _schema(db)
        if not _mandate_ok(mandate, now):
            return False
        action = candidate.get("action")
        if action not in ("OPEN", "CLAIM", "RECENTER"):
            return False
        if mandate.get("action") != action:
            return False
        features = _features(candidate, value, mandate, pools, report)
        if db.execute("SELECT count(*) FROM ai_decisions").fetchone()[0] >= 100:
            return False
        hour, day = _counts(db, now)
        if hour >= MAX_PER_HOUR or day >= MAX_PER_DAY:
            return False
        if not _news([features], report):
            return False
        if report and report.get("environment") == "mainnet":
            refreshed = clock()
            if (
                type(refreshed) is not int
                or refreshed < now
                or not _mandate_ok(mandate, refreshed)
            ):
                return False
            now = refreshed
        if _dedup(db, now, features):
            return False
        nonce = secrets.token_hex(16)
        if _nonce_used(db, nonce):
            return False
        prompt = _canon({"nonce": nonce, "features": features})
        if len(prompt) > MAX_PROMPT or not _preflight(advisor, prompt, report):
            return False
        _log(db, now, nonce, dict(features, failure_stage="interrupted"), "HOLD", "ERROR", False)
        _commit(db)
        attempt = (nonce, features)
        data = _reply(advisor(prompt), nonce)
        choice, reason = data["choice"], data["reason"]
        if choice not in (action, "HOLD"):
            raise _ReplyFailure("reason")
        after = clock()
        if type(after) is not int or not now <= after <= now + MAX_AGE:
            raise _ReplyFailure("age")
        if not _mandate_ok(mandate, after):
            raise _ReplyFailure("mandate")
        allowed = choice == action
        db.execute(
            "UPDATE ai_decisions SET features=?,choice=?,reason=?,allowed=? WHERE nonce=?",
            (_canon(features), choice, reason, int(allowed), nonce),
        )
        _commit(db)
        return allowed
    except Exception as error:  # noqa: BLE001 - any advisor failure vetoes the proposal
        if isinstance(db, sqlite3.Connection):
            _failed_attempt(db, attempt, error)
        return False


def _stamp(value):
    """Only source timestamps, never substitute collection time for measurement."""
    from datetime import datetime

    if type(value) is int and value >= 0:
        return value
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value)
        return int(stamp.timestamp()) if stamp.tzinfo is not None else None
    except (ValueError, OverflowError):
        return None


def _checks_ok(checks, names):
    rows = [checks.get(name) for name in names]
    if any(isinstance(row, dict) and ("error" in row or bool(row.get("reasons"))) for row in rows):
        return False
    if not rows or any(not isinstance(row, dict) or row.get("reasons") != [] for row in rows):
        return None
    return True


def _legacy_report(report):
    """The original bounded admission-summary API, not a raw source snapshot.

    This API carries coverage/presence, not source dates or positive check results.
    Raw RiskProvider.report must never fall back to it after a missing date.
    """
    return isinstance(report, dict) and not any(
        k in report for k in ("scope", "snapshot_id", "evaluated_at", "sources")
    )


def _fundamentals(report):
    """Bounded projection of the SAME raw evidence admitted by RiskProvider."""
    if report.get("environment") != "mainnet":
        return None
    checks = report.get("checks", {})
    assets = report.get("scope", {}).get("assets", report.get("assets"))
    sources = report.get("sources", [])
    fetched = [_stamp(source.get("fetched_at")) for source in sources]
    return {
        "scope": "".join(code for asset, code in (("ETH", "E"), ("USDC", "U"), ("cbBTC", "B"))
                         if asset in assets) if isinstance(assets, list) else None,
        "evaluated_at": _stamp(report.get("evaluated_at")),
        "fetched_at": min(fetched) if fetched and all(t is not None for t in fetched) else None,
        "usdc_measured_at": _stamp(checks.get("usdc_reserves", {}).get("measurement_at")),
        "btc_measured_at": _stamp(checks.get("cbbtc_reserves", {}).get("measurement_at")),
        "checks": [
            _checks_ok(checks, ("base_chain", "base_safe")),
            _checks_ok(checks, ("ethereum",)),
            _checks_ok(checks, ("base_status", "circle_status")),
            _checks_ok(checks, ("usdc_reserves",)),
            _checks_ok(checks, ("usdc_token",)),
            _checks_ok(checks, ("advisory:ethereum/go-ethereum", "advisory:ethereum/consensus-specs",
                                "advisory:ethereum-optimism/optimism", "advisory:circlefin/stablecoin-evm")),
            _checks_ok(checks, ("cbbtc_reserves",)),
        ],
    }


def _risk_fresh(report, now):
    """Reapply source-age rules; a fresh mandate cannot refresh old sources."""
    if not report or report.get("environment") != "mainnet":
        return True
    if _legacy_report(report):
        # No source-date claim: independently admitted legacy summaries keep
        # their original mandate lifetime and their original transport schema.
        return report.get("allowed") is True and not report.get("reason_codes")
    from datetime import UTC, datetime

    from risk_evidence import expired_checks

    evaluated = _stamp(report.get("evaluated_at"))
    try:
        return (
            report.get("allowed") is True and report.get("critical") is not True
            and report.get("reason_codes") == []
            and evaluated is not None and 0 <= now - evaluated <= 300
            and bool(report.get("checks")) and bool(report.get("sources"))
            and all(isinstance(row, dict) and "error" not in row and row.get("reasons") == []
                    for row in report["checks"].values())
            and not expired_checks(report, datetime.fromtimestamp(now, UTC))
        )
    except (KeyError, ValueError, TypeError, OverflowError):
        return False


def _ready(mandate, report, now, window=TIMEOUT, *, research_only=False):
    checked = mandate.get("checked_at")
    return (_mandate_ok(mandate, now, research_only=research_only) and type(checked) is int and checked <= now
            and mandate["expires_at"] - now > window
            and _risk_fresh(report, now) and _risk_fresh(report, now + window))


def _local_refusal(report, option_reports, reason):
    """Publish a local veto without manufacturing a model attempt or decision."""
    for raw in [report, *option_reports]:
        if isinstance(raw, dict):
            raw["ai_local_refusal"] = reason


def _temporal_refusal(reports, now, window):
    if any(not _risk_fresh(r, now) or not _risk_fresh(r, now + window) for r in reports):
        return "ai_sources_stale"
    return "ai_window_expired"


def _news(options, report, cache=None):
    """Keep the existing production news gate; never send bulletin text to AI."""
    if not report or report.get("environment") != "mainnet":
        return True
    from operator_notes import bulletin

    report["news_hold"] = "news_missing"
    if cache is None:
        cache = {}
    if "topic" not in cache:
        cache["topic"] = bulletin()
    topic = cache["topic"]
    if topic == "security":
        report["news_hold"] = "news_security"
        return False
    if topic not in ("quiet", "upgrade", "publication"):
        return False
    report.pop("news_hold")
    checks = report.get("checks", {})
    for option in options:
        option["risk"].update(
            ethereum_48h=topic,
            usdc_usd=_num(checks.get("usdc_price", {}).get("last"), 0, 2),
            usdc_reserves_checked=("usdc_reserves" in checks) if _legacy_report(report)
            else _checks_ok(checks, ("usdc_reserves",)),
            cbBTC_reserves_checked=("cbbtc_reserves" in checks) if _legacy_report(report)
            else _checks_ok(checks, ("cbbtc_reserves",)),
            advisory_sources=sum(k.startswith("advisory:") for k in checks) if checks else None,
        )
    return True


def _tick_history(ticks, times):
    if not ticks:
        return None
    if len(ticks) > 32 or any(_int(t, -887272, 887272) is None for t in ticks):
        raise ValueError("tick history")
    timed = (
        isinstance(times, (list, tuple))
        and len(times) == len(ticks)
        and all(_int(t, 0, 2**63 - 1) is not None for t in times)
        and all(a < b for a, b in pairwise(times))
    )
    return {
        "tick": ticks[-1],
        "dtick": [t - ticks[-1] for t in ticks],
        "at": times[-1] if timed else None,
        "ds": [t - times[-1] for t in times] if timed else None,
    }


def _preflight(advisor, prompt, report):
    """Only a real provider adapter opts in; local refusals are not API attempts."""
    prepare = getattr(advisor, "prepare", None)
    if prepare is None:
        return True
    try:
        prepare(prompt)
    except ValueError:
        if isinstance(report, dict):
            report["ai_local_refusal"] = "wire_or_window"
        return False
    return True


def _post_free(mandate, value):
    """Bounded human token balances from the independently checked mandate.

    OPEN's USDC delta is separate from its core-asset balance intervals.
    Service balances are exact simulated raw values. No candidate estimates.
    """
    from valuation import DECIMALS, TOKENS

    service = mandate.get("expected_service", {}).get("balances", {})
    bounds = mandate.get("expected_asset_balances", {})
    result = {}
    for symbol in ("ETH", "USDC", "cbBTC"):
        token = TOKENS[symbol]
        raw = service.get(token) if service else bounds.get(token)
        if mandate["action"] == "OPEN" and symbol == "USDC":
            delta = mandate.get("expected_usdc_delta")
            if isinstance(delta, (list, tuple)) and len(delta) == 2:
                before = int(value["assets"][symbol]["free_raw"])
                raw = [before + d for d in delta]
        if raw is None:
            result[symbol] = None
            continue
        interval = raw if isinstance(raw, (list, tuple)) else [raw, raw]
        if len(interval) != 2 or any(type(n) is not int or n < 0 for n in interval):
            raise ValueError("post balances")
        if interval[0] > interval[1]:
            raise ValueError("post interval")
        amounts = [_human(n, DECIMALS[symbol]) for n in interval]
        result[symbol] = amounts[0] if amounts[0] == amounts[1] else amounts
    return result


def _human(raw, decimals):
    whole, part = divmod(raw, 10**decimals)
    return f"{whole}.{part:0{decimals}d}".rstrip("0").rstrip(".")


def _scaled(raw, decimals):
    if raw is None or isinstance(raw, bool):
        return None
    return _num(str(Decimal(str(raw)).scaleb(-decimals)), 0, 1e15)


def _size(candidate, mandate, *, research_only=False):
    action = candidate["action"]
    exp = candidate["expected" if action == "OPEN" else "expected_postconditions"]
    # Postconditions use raw units; mandate reserves are already human USDC.
    reserve = (
        _scaled(exp["min_free_usdc_raw"], 6)
        if "min_free_usdc_raw" in exp
        else _num(str(mandate.get("reserve_usdc")), 0, 1e15)
    )
    return {
        "new_principal_usdc": _scaled(candidate.get("principal"), 6)
        if action == "OPEN"
        else 0,
        "reused_principal_cap_usd": _num(
            str(exp.get("max_position_principal_usd")), 0, 1e15
        ),
        **({"allocation_target_usd": candidate["allocation"]["target_usd"],
            "allocation_old_usd": candidate["allocation"]["old_principal_usd"],
            "allocation_sibling_usd": candidate["allocation"]["sibling_principal_usd"],
            "allocation_caps_usd": ["40", "50"]} if 'allocation' in candidate else {}),
        "reserve_usdc": reserve,
        **({"swap_usdc": _scaled(exp["swap_amount_in"], 6),
            "swap_min_raw": str(exp["min_amount_out"]),
            **({"mint_caps_raw": [str(exp["mint_cap0_raw"]), str(exp["mint_cap1_raw"])],
                "mint_ceiling_usd": exp["mint_principal_ceiling_usd"],
                # Scope of the AI proposal, never a signer authorization.
                "unsigned_only": research_only or mandate.get("execution_authorized") is False}
               if "mint_cap0_raw" in exp else {})}
           if action in ("RECENTER", "TOPUP") and exp.get("swap_amount_in") else {}),
        **({"topup_gross_usdc": _scaled(exp["max_usdc_debit_raw"], 6)} if action == "TOPUP" else {}),
    }


def _portfolio(value):
    nav = _num(str(value.get("principal_usd")), 0, 1e15)
    weights, free = {}, {}
    for symbol in ("ETH", "USDC", "cbBTC"):
        asset = value["assets"].get(symbol, {})
        available = _num(str(asset.get("free_usd")), 0, 1e15)
        locked = _num(str(asset.get("lp_principal_usd")), 0, 1e15)
        free[symbol] = available
        weights[symbol] = (
            _num((available + locked) / nav, 0, 1)
            if nav and available is not None and locked is not None
            else None
        )
    simulation = _num(value.get("claim_sim_usd"), 0, 1e15, precise=True)
    risk = _num(value.get("claim_risk_usd"), 0, 1e15, precise=True)
    return {
        "principal_usd": nav,
        "weights": weights,
        "free_usd": free,
        "lp_principal_usd": _num(str(value.get("lp_principal_usd")), 0, 1e15),
        "position_count": len(value["positions"]),
        **({"claim_risk_usd": str(value["claim_risk_usd"])} if risk is not None and len(value["positions"]) == 1 else {}),
        **({"claim_sim_usd": simulation} if simulation is not None else {
            "unclaimed_fees_usd": _num(str(value.get("fees", {}).get("usd")), 0, 1e15),
        }),
    }


def _history(db):
    """Decisions are not fills. Expose bounded order results only if present."""
    # Put the latest real decision first: the wire budget may retain only one
    # entry. Failed/interrupted calls are context, not model-selected HOLDs.
    decisions = []
    for created, choice, reason, allowed, text in db.execute(
        "SELECT created,choice,reason,allowed,features FROM ai_decisions ORDER BY id DESC LIMIT 100"
    ):
        previous = _strict_loads(text)
        failed = (
            "failure_stage" in previous
            or ("options" in previous and "selected_index" not in previous)
        )
        index = previous.get("selected_index")
        market = previous.get("market", {})
        options = previous.get("options", [])
        if type(index) is int:
            selected = next((o for o in options if o.get("index") == index), None)
            if selected is not None:
                market = selected["market"]
        pair = market.get("pair")
        decisions.append(
            {
                "created": _int(created, 0, 2**63 - 1),
                "choice": choice if not failed and choice in CHOICES else "HOLD",
                "reason": "ATTEMPT_FAILED" if failed else reason if reason in REASONS else "ERROR",
                "pair": pair if not failed and pair in ("ETH/USDC", "USDC/cbBTC") else None,
                "allowed": not failed and allowed == 1,
            }
        )
    latest_real = next((i for i, d in enumerate(decisions) if d["reason"] != "ATTEMPT_FAILED"), None)
    if latest_real is not None:
        decisions.insert(0, decisions.pop(latest_real))
    decisions = decisions[:3]
    results = None
    columns = {r[1] for r in db.execute("PRAGMA table_info(orders)")}
    if {"created", "confirmed", "success", "paid"} <= columns:
        results = [
            {
                "confirmed_at": _int(confirmed, 0, 2**63 - 1),
                "success": bool(success)
                if type(success) is int and success in (0, 1)
                else None,
                "paid_wei": _int(paid, 0, 2**63 - 1),
            }
            for confirmed, success, paid in db.execute(
                "SELECT confirmed,success,paid FROM orders ORDER BY created DESC LIMIT 3"
            )
        ]
    return {"decisions": decisions, "execution_results": results}


def choose(db, candidates, value, mandate, advisor, clock, *, pools=(), report=None, research_only=False):
    """Select an ORIGINAL proposal, never create/resize/authorize one.

    ``mandate`` is a list of individually verified dicts, aligned with candidates.
    Caller still owns full mandate verification, serialization and execution guards.
    Admitted calls share permit's durable quotas, including failed API attempts.
    Secret-free provider preflight refusals are labelled but consume no quota.
    Reply keys: nonce, choice, reason. Choice is HOLD or one exact menu token;
    a sole option uses its action without a number. The original index and
    action are resolved together locally, never independently supplied by AI.
    Generic oversized sets fail closed. Allocation menus of up to 128 inputs
    are planned to a bounded representative set before transport (never resized).
    Both pairs/directions and any CLAIM comparator must survive or selection
    refuses; exclusions/economic comparisons are saved in menu_audit.
    Alternatives without provider-timeout headroom are omitted without
    renumbering. Wire carries the original dates; no admission is refreshed here.
    Only the selected mandate and its bound source evidence must remain fresh
    after the reply. All independent execution gates still apply.
    """
    # Research selection always writes allowed=False. It accepts both explicit
    # unsigned evidence and native capped mandates without rewriting either.
    # Normal selection retains independent admission; both signers still veto
    # physical capped execution unconditionally.
    if type(research_only) is not bool or not isinstance(db, sqlite3.Connection):
        return None
    attempt = None
    try:
        if db.in_transaction:
            return None
        if not callable(advisor) or not callable(clock) or not isinstance(value, dict):
            return None
        if (
            not isinstance(candidates, list)
            or not candidates
            or (len(candidates) > MAX_OPTIONS and not all(
                c.get('action') == 'CLAIM' or 'allocation' in c for c in candidates
                if isinstance(c, dict)))
            or len(candidates) > 128
            or not isinstance(mandate, list)
            or len(mandate) != len(candidates)
        ):
            return None
        now = clock()
        if type(now) is not int or now < 0:
            return None
        if report is not None and (
            report.get("allowed") is not True or report.get("critical") is True
        ):
            return None
        modern = research_only or (report is not None and not _legacy_report(report)) or any(
            isinstance(m, dict) and m.get("_ai_report") is not None and not _legacy_report(m["_ai_report"])
            for m in mandate
        )
        # Only provider adapters declare the configured transport budget via
        # prepare. Generic local selectors still face both post-reply guards.
        window = TIMEOUT if callable(getattr(advisor, "prepare", None)) else 0
        options, option_reports = [], []
        for index, (candidate, m) in enumerate(zip(candidates, mandate)):
            if (
                not isinstance(candidate, dict)
                or not isinstance(m, dict)
                or m.get("complete") is not True
                or m.get("critical") is not False
                or type(m.get("expires_at")) is not int
                or candidate.get("action") not in CHOICES[1:]
                or m.get("action") != candidate["action"]
            ):
                return None
            own_report = m.get("_ai_report", report)
            if ("_ai_report" in m and not isinstance(own_report, dict)) or (
                own_report is not None and (own_report.get("allowed") is not True
                                           or own_report.get("critical") is True)
            ):
                return None
            option = _features(candidate, value, m, pools, own_report)
            option.update(index=index, size=_size(candidate, m, research_only=research_only))
            if modern:
                option["validity"] = {k: m.get(k) for k in ("checked_at", "expires_at")}
            if candidate["action"] == "OPEN" and "risk_left_usd" in candidate.get(
                "market_snapshot", {}
            ):
                option["size"]["risk_left_usd"] = _num(
                    candidate["market_snapshot"]["risk_left_usd"], 0, 50
                )
            option["size"]["post_free_tokens"] = _post_free(m, value)
            options.append(option)
            option_reports.append(own_report)
        for raw in [report, *option_reports]:
            if isinstance(raw, dict):
                raw.pop("ai_local_refusal", None)
        _schema(db)
        hour, day = _counts(db, now)
        if (
            db.execute("SELECT count(*) FROM ai_decisions").fetchone()[0] >= 100
            or hour >= MAX_PER_HOUR
            or day >= MAX_PER_DAY
        ):
            return None
        news_cache = {}
        if not _news([], report, news_cache):
            return None
        for option, own_report in zip(options, option_reports):
            if not _news([option], own_report, news_cache):
                if isinstance(report, dict) and isinstance(own_report, dict):
                    report["news_hold"] = own_report.get("news_hold", "news_missing")
                return None
        # Complete local reads before taking the request's temporal snapshot.
        portfolio = _portfolio(value)
        history = _history(db)
        history["verified"] = outcome.summary(db, value)
        refreshed = clock()
        if type(refreshed) is not int or refreshed < now:
            _local_refusal(report, option_reports, "ai_clock_invalid")
            return None
        if not _risk_fresh(report, refreshed) or not _risk_fresh(report, refreshed + window):
            _local_refusal(report, option_reports, "ai_sources_stale")
            return None
        # Expiry belongs to an alternative, not to the portfolio. Preserve the
        # caller's indices: removing index 0 must never turn index 1 into 0.
        fresh = [
            (option, own_report)
            for option, own_report in zip(options, option_reports)
            if _ready(mandate[option["index"]], own_report, refreshed, window, research_only=research_only)
        ]
        if not fresh:
            _local_refusal(report, option_reports, _temporal_refusal(option_reports, refreshed, window))
            return None
        options, option_reports = map(list, zip(*fresh))
        menu_audit = None
        allocation_menu = (
            any('allocation' in c for c in candidates)
            and all(c.get('action') == 'CLAIM' or 'allocation' in c for c in candidates)
            and {o['market']['pair'] for o in options} == set(planning_menu.PAIRS)
        )
        if len(candidates) > MAX_OPTIONS or allocation_menu:
            all_reports = {o['index']: r for o, r in zip(options, option_reports)}
            options, menu_audit = planning_menu.representative(options, limit=MAX_OPTIONS)
            menu_audit['excluded'].extend(
                {'index': i, 'reason': 'insufficient_validity_window'}
                for i in range(len(candidates)) if i not in all_reports)
            option_reports = [all_reports[o['index']] for o in options]
        offered = {option["index"] for option in options}
        bound_reports = {o["index"]: deepcopy(r) for o, r in zip(options, option_reports)}
        bound_risk = deepcopy(report)
        now = refreshed
        features = {"options": options, "portfolio": portfolio}
        if menu_audit is not None:
            features['menu_audit'] = menu_audit
        if research_only:
            features["selection_scope"] = "UNSIGNED_RESEARCH_NOT_AUTHORIZATION"
        if modern:
            features["as_of"] = now
        if _dedup(db, now, features):
            return None
        nonce = secrets.token_hex(16)
        if _nonce_used(db, nonce):
            return None
        # History is context, NOT part of the dedup fingerprint: our own attempt
        # must not turn an otherwise identical portfolio into a new paid request.
        prompt_features = {k: v for k, v in features.items() if k != 'menu_audit'}
        tokens = selection_menu(options)
        prompt = _canon({"nonce": nonce, "features": prompt_features, "history": history,
                         "menu": list(tokens) if len(tokens) == 1 else "".join(tokens)})
        if len(prompt.encode("utf-8")) > MAX_SELECTOR_PROMPT:
            if isinstance(report, dict):
                report["ai_local_refusal"] = "selector_context"
            for own_report in option_reports:
                if isinstance(own_report, dict):
                    own_report["ai_local_refusal"] = "selector_context"
            return None
        bound_candidates, bound_mandates = deepcopy(candidates), deepcopy(mandate)
        originals = tuple(candidates)
        if not _preflight(advisor, prompt, report):
            for own_report in option_reports:
                if isinstance(own_report, dict):
                    own_report["ai_local_refusal"] = "wire_or_window"
            return None
        sent = clock()
        if type(sent) is not int or sent < now:
            _local_refusal(report, option_reports, "ai_clock_invalid")
            return None
        if not _risk_fresh(report, sent) or not _risk_fresh(report, sent + window):
            _local_refusal(report, option_reports, "ai_sources_stale")
            return None
        if not all(_ready(mandate[o["index"]], r, sent, window, research_only=research_only) for o, r in zip(options, option_reports)):
            # Preparation used the remaining window: no charge and no relabelled
            # deadline. A later controller observation may propose a fresh menu.
            _local_refusal(report, option_reports, _temporal_refusal(option_reports, sent, window))
            return None
        _log(db, now, nonce, dict(features, failure_stage="interrupted"), "HOLD", "ERROR", False)
        _commit(db)
        attempt = (nonce, features)
        data = _reply(advisor(prompt), nonce, selector=True, options=options)
        choice, reason, index = data["choice"], data["reason"], data["index"]
        if (
            candidates != bound_candidates
            or mandate != bound_mandates
            or any(c is not old for c, old in zip(candidates, originals))
        ):
            raise _ReplyFailure("mutation")
        if choice == "HOLD":
            if index is not None:
                raise _ReplyFailure("index")
        elif (
            type(index) is not int
            or index not in offered
            or originals[index]["action"] != choice
        ):
            raise _ReplyFailure("index")
        after = clock()
        if type(after) is not int or not now <= after <= now + MAX_AGE:
            raise _ReplyFailure("age")
        if choice != "HOLD" and (
            not _mandate_ok(mandate[index], after, research_only=research_only) or not _risk_fresh(report, after)
            or not _risk_fresh(bound_risk, after) or not _risk_fresh(bound_reports[index], after)
        ):
            raise _ReplyFailure("mandate")
        if (
            candidates != bound_candidates
            or mandate != bound_mandates
            or any(c is not old for c, old in zip(candidates, originals))
        ):
            raise _ReplyFailure("mutation")
        selected = choice != "HOLD"
        # Index is persisted only after strict binding; never store raw AI text.
        logged = dict(features, selected_index=index)
        db.execute(
            "UPDATE ai_decisions SET features=?,choice=?,reason=?,allowed=? WHERE nonce=?",
            (_canon(logged), choice, reason, int(selected and not research_only), nonce),
        )
        _commit(db)
        return originals[index] if selected else None
    except Exception as error:  # noqa: BLE001 - malformed context, advisor or persistence failure vetoes execution
        _failed_attempt(db, attempt, error)
        return None


def latest_explanation(db):
    """Read-only Russian screenreader explanation of the latest decision."""
    try:
        row = db.execute(
            "SELECT reason FROM ai_decisions ORDER BY id DESC LIMIT 1"
        ).fetchone()
        if not row:
            return "Решений пока нет."
        return RU.get(row[0], "Неизвестное решение.")
    except sqlite3.Error:
        return "Объяснение недоступно."
