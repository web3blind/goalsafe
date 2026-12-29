"""DeepSeek Flash HTTPS client: explicit key, no env, no redirects, no tools."""

import http.client
import json
from decimal import ROUND_CEILING, Decimal, localcontext

HOST = "api.deepseek.com"
PATH = "/chat/completions"
TIMEOUT = 8
MAX_RESPONSE = 65536
FOLLOW_REDIRECTS = False
MODEL = "deepseek-flash"
FINISH_REASON = "stop"
MAX_TOKENS = 180

MAX_PROMPT = 8192

SYSTEM = (
    "LP selector. Return JSON only: nonce (copy), choice, reason. "
    "Choose one option/action, or legacy features.action. Never invent or resize. "
    "Action reasons: RISK_OK, ECONOMICS_OK, MARKET_CALM. HOLD reasons: RISK_HIGH, "
    "RISK_UNKNOWN, ECONOMICS_BAD, MARKET_UNSTABLE, MANDATE_STALE, MANDATE_INCOMPLETE, ERROR. "
    "Compare fees/costs, weights/reserve, size/range, depth, peg/news and prior results. "
    "Independent limits/mandates still apply. Unknown is not zero; forecasts are not "
    "earnings; approvals are not fills; quiet news is not safety. Material uncertainty: HOLD."
)


def selection_menu(options):
    """Exact response tokens bound to original indices, never parsed as numbers.

    A single option needs only its action. Multiple options get unique tokens;
    their order matches the transmitted rows, including sparse original indices.
    """
    if not isinstance(options, list) or not 1 <= len(options) <= 12:
        raise ValueError("bounded options required")
    indices = [o.get("index") for o in options]
    if (any(type(i) is not int or not 0 <= i < 128 for i in indices)
            or indices != sorted(set(indices))):
        raise ValueError("option order")
    actions = ("OPEN", "CLAIM", "RECENTER", "TOPUP")
    result = {}
    for row, option in enumerate(options):
        action, index = option.get("action"), option["index"]
        if type(action) is not str or action not in actions:
            raise ValueError("option action")
        if action == 'TOPUP':
            size = option.get('size', {})
            gross = size.get('topup_gross_usdc')
            if (type(gross) not in (int, float) or not 0 < gross <= 50
                    or size.get('new_principal_usdc') != 0
                    or any(size.get(k) is None for k in ('swap_usdc', 'swap_min_raw',
                           'allocation_target_usd', 'allocation_old_usd', 'allocation_sibling_usd', 'allocation_caps_usd'))
                    or not option.get('economics', {}).get('incremental_forecast_usd')):
                raise ValueError('incomplete TOPUP')
        token = action if len(options) == 1 else chr(ord("A") + row)
        result[token] = (action, index)
    return result


# Selector-only transport schema. Columns broadcast scalars; arrays are indexed
# by the ORIGINAL option order. Never truncate options or cast unknown to zero.
SELECTOR_SYSTEM = (
    "Net risk/cost>HOLD;2LP room."
    "JSON only;exact keys nonce,choice,reason;copy nonce."
    'choice="HOLD"|menu[row];menu aligns rows;copy exact token.'
    "reason:act=RISK_OK,ECONOMICS_OK,MARKET_CALM;"
    "HOLD=RISK_{HIGH,UNKNOWN},ECONOMICS_BAD,MARKET_UNSTABLE,MANDATE_{STALE,INCOMPLETE},ERROR."
    "O/D:scalar|[row]|{v,i}=v[i[row]]."
    "P $ETH/USDC/cbBTC;D[t,choice,reason,pair,ok]!=fills;X[t,ok,wei]."
    "post=free bounds;dt/ds:tLast|tick/at;dLo/Hi+tick."
    "OPEN=gas;yield forecast;null unknown."
)
WIRE_BUDGET = 1600

OPTION_FIELDS = {
    "action": ("action",),
    "pair": ("market", "pair"),
    "depth$": ("market", "depth_usd"),
    "yield/day": ("market", "fee_yield_per_day"),
    "ppm": ("market", "fee_ppm"),
    "tick": ("market", "current_tick"),
    "loTick": ("market", "tick_lower"),
    "hiTick": ("market", "tick_upper"),
    "ETH$": ("market", "eth_price_usd"),
    "costMax$": ("economics", "cost_upper_usd"),
    "claimMin$": ("economics", "claim_min_usd"),
    "sources": ("risk", "status_sources_complete"),
    "ignored": ("risk", "ignored_events"),
    "news48h": ("risk", "ethereum_48h"),
    "USDC$": ("risk", "usdc_usd"),
    "USDCres": ("risk", "usdc_reserves_checked"),
    "BTCres": ("risk", "cbBTC_reserves_checked"),
    "advisories": ("risk", "advisory_sources"),
    "newUSDC": ("size", "new_principal_usdc"),
    "reuseMax$": ("size", "reused_principal_cap_usd"),
    "swapUSDC": ("size", "swap_usdc"),
    "swapMinRaw": ("size", "swap_min_raw"),
    "reserveUSDC": ("size", "reserve_usdc"),
    "riskLeft$": ("size", "risk_left_usd"),
    "postETH": ("size", "post_free_tokens", "ETH"),
    "postUSDC": ("size", "post_free_tokens", "USDC"),
    "postBTC": ("size", "post_free_tokens", "cbBTC"),
    "tLast": ("market", "tick_history", "tick"),
    "dt": ("market", "tick_history", "dtick"),
    "at": ("market", "tick_history", "at"),
    "ds": ("market", "tick_history", "ds"),
}
TEMPORAL_FIELDS = {"life": ("validity",), "proof": ("risk", "fundamentals")}

# Lossless overflow format: no action ordering assumptions or discarded columns.
FACTORED_SYSTEM = (
    "JSON only;exact keys nonce,choice,reason;copy nonce;"
    'choice="HOLD"|menu[row];menu aligns rows;copy exact token.'
    "act:{RISK,ECONOMICS}_OK|MARKET_CALM;HOLD:RISK_{HIGH,UNKNOWN}|ECONOMICS_BAD|"
    "MARKET_UNSTABLE|MANDATE_{STALE,INCOMPLETE}|ERROR."
    "S all;G:CSV/hex/rows."
    "Net risk/cost>HOLD;2LP room;null=?;issuer/bounds!=OK."
    "E/U/B=ETH/USDC/cbBTC;post=freeBounds;dLo/Hi+tick;dt/ds+tick/at."
    "yield~."
)


def _temporal(value, now, proof=False):
    if not isinstance(value, dict):
        return None
    if type(now) is not int or now < 0:
        raise ValueError("selector time required")
    if proof:
        names = ("evaluated_at", "fetched_at", "usdc_measured_at", "btc_measured_at")
        return [value.get("scope"), *[
            value[k] - now if type(value.get(k)) is int and type(now) is int else None
            for k in names
        ], "".join("1" if v is True else "0" if v is False else "?"
                   for v in value["checks"]) if isinstance(value.get("checks"), list) else None]
    return [value[k] - now if type(value.get(k)) is int and type(now) is int else None
            for k in ("checked_at", "expires_at")]


def _merge_tables(tables, count):
    """Merge partially correlated groups only when their exact JSON is smaller."""
    def encoded(value):
        return len(json.dumps(value, separators=(",", ":"), ensure_ascii=True))

    while len(tables) > 1:
        best = None
        for i, left in enumerate(tables):
            for j in range(i + 1, len(tables)):
                right = tables[j]
                unique, identities, mapping = [], [], []
                for row in range(count):
                    values = left[2][int(left[1][row], 16)] + right[2][int(right[1][row], 16)]
                    identity = json.dumps(values, separators=(",", ":"), allow_nan=False)
                    if identity not in identities:
                        identities.append(identity)
                        unique.append(values)
                    mapping.append(format(identities.index(identity), "x"))
                merged = [left[0] + "," + right[0], "".join(mapping), unique]
                saving = encoded(left) + encoded(right) + 1 - encoded(merged)
                if saving > 0 and (best is None or saving > best[0]):
                    best = (saving, i, j, merged)
        if best is None:
            break
        _, i, j, merged = best
        tables[i] = merged
        del tables[j]
    return tables


def _selection_scope(wire):
    """Describe proposal scope, not signer support or an execution permit."""
    flags = [_column_cell(wire["O"]["unsignedOnly"], i) for i in range(wire["N"])]
    meanings = ((0, "candidate,recheck"), (1, "research,!exec"))
    present = [f"{flag}={meaning}" for flag, meaning in meanings
               if any(type(v) in (bool, int) and v == flag for v in flags)]
    return "uOnly:" + ";".join(present or ["?=unknown"]) + "."


def _factored(wire, recent):
    """Factor correlated columns by their exact equality pattern, not by pair.

    This handles arbitrary action order, differing histories/risk, and balances
    with 18 decimals. No rounding, truncation, or executable decompression.
    """
    shared, groups = {}, {}
    columns = dict(wire["O"])
    if "proof" in columns:
        for key, bit in (("sources", 2), ("USDCres", 3), ("BTCres", 6)):
            if key in columns and all(
                isinstance(_column_cell(columns["proof"], i), list)
                and isinstance(_column_cell(columns["proof"], i)[-1], str)
                and _column_cell(columns["proof"], i)[-1][bit] == (
                    "1" if _column_cell(columns[key], i) is True else
                    "0" if _column_cell(columns[key], i) is False else "?"
                ) for i in range(wire["N"])
            ):
                del columns[key]  # Identical typed result is already in proof.
    aliases = {"ETH$": "E$", "USDC$": "U$", "advisories": "advSrc#", "ignored": "ign#",
               "news48h": "news48", "newUSDC": "newU", "swapUSDC": "swapU",
               "reserveUSDC": "resU", "postETH": "postE", "postUSDC": "postU",
               "postBTC": "postB", "USDCres": "Ures", "BTCres": "Bres",
               "unsignedOnly": "uOnly"}
    for key, column in columns.items():
        values = [_column_cell(column, i) for i in range(wire["N"])]
        if key in ("mintCapsRaw", "mintMax$", "target$", "old$", "sibling$", "caps$", "swapMinRaw"):
            values = [_wire_amount(value) for value in values]
        if key in ("sources", "USDCres", "BTCres", "unsignedOnly"):
            values = [int(value) if type(value) is bool else value for value in values]
        key = aliases.get(key, key)
        unique, identities, indices = [], [], []
        for value in values:
            identity = json.dumps(value, separators=(",", ":"), allow_nan=False)
            if identity not in identities:
                identities.append(identity)
                unique.append(value)
            indices.append(identities.index(identity))
        if len(unique) == 1:
            shared[key] = unique[0]
        else:
            group = groups.setdefault(tuple(indices), [])
            group.append((key, unique))
    tables = []
    for indices, fields in groups.items():
        tables.append([",".join(k for k, _ in fields), "".join(format(i, "x") for i in indices),
                       [list(row) for row in zip(*(values for _, values in fields))]])
    packed = {k: v for k, v in wire.items() if k != "O"}
    packed.update(S=shared, G=_merge_tables(tables, wire["N"]))
    packed["D"] = [[d["created"], d["choice"], d["reason"], d["pair"],
                    int(d["allowed"]) if type(d["allowed"]) is bool else d["allowed"]] for d in recent]
    if wire["X"] is not None:
        packed["X"] = [[t, int(ok) if type(ok) is bool else ok, paid] for t, ok, paid in wire["X"]]
    system = FACTORED_SYSTEM
    if "unsignedOnly" in wire["O"]:
        system += "mintCapsRaw=token0/1 caps;mintMax$=cap$;" + _selection_scope(wire)
    if "life" in wire["O"]:
        system += "life=(at,exp)-now."
    if "proof" in wire["O"]:
        system += "proof=scope,(eval,fetch,U,B)-now;1/0/?=Base,ETH,status,Ures,Utoken,adv,Bres."
    if wire["D"]:
        system += "D[t,act,why,pair,ok]!=fills."
    if wire["X"]:
        system += "X[t,ok,wei]."
    if any(_column_cell(wire['O'].get('action'), i) == 'OPEN' for i in range(wire['N'])):
        system += 'OPEN=gas.'
    prompt = json.dumps(_integers(packed), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET:
        # Same cells, fewer JSON row delimiters. F rows are flat in CSV-key
        # order; nested cells (e.g. token0/1 caps) remain nested and exact.
        units = {'postE': ('postE18',18), 'postU': ('postU6',6), 'postB': ('postB8',8)}
        def scaled(key, cell):
            return _scale(cell, units[key][1]) if key in units else cell
        packed['F'] = [[','.join(units.get(k,(k,0))[0] for k in names.split(',')), indices,
                        [scaled(k,cell) for row in rows for k,cell in zip(names.split(','),row)]]
                       for names, indices, rows in packed.pop('G')]
        packed['S'] = [','.join(units.get(k,(k,0))[0] for k in packed['S']),
                       [scaled(k,v) for k,v in packed['S'].items()]]
        system = (
            'JSON:nonce=copy,choice,reason='
            'RISK_{OK,HIGH,UNKNOWN}|ECONOMICS_{OK,BAD}|MARKET_{CALM,UNSTABLE}|'
            'MANDATE_{STALE,INCOMPLETE}|ERROR;'
            'choice:HOLD|menu[row](exact).'
            'S:CSV/val;F:CSV/hex/flat;risk/cost>HOLD;2LProom;null=?;yield~.'
            'P ETH/USDC/cbBTC;postE18/U6/B8:free;dLo/Hi+tick;dt/ds+tick/at.'
        )
        if 'unsignedOnly' in wire['O']:
            system += 'mintCapsRaw:0/1;' + _selection_scope(wire)
        if 'life' in wire['O']:
            system += 'life=(at,exp)-now.'
        if 'proof' in wire['O']:
            system += 'proof=scope,(eval,fetch,U,B)-now;1/0/?=Base,ETH,status,Ures,Utoken,adv,Bres.'
        if wire['D']:
            system += 'D:t/act/why/pair/ok!=fill;'
        if wire['X']:
            system += 'X:t/ok/wei'
        prompt = json.dumps(_integers(packed), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET:
        raise ValueError("AI wire budget")
    return system, prompt


def wire_request(prompt):
    """Return (system, wire prompt); legacy permit stays verbatim.

    Synthetic advisors still receive choose's full features/history JSON. The
    provider adapter also calls this for secret-free preflight before admission.
    Oversized contexts raise before I/O, never by dropping candidate actions.
    Claim net, excursion and redundant LP totals remain exactly derivable from
    claimMin/costMax, dt and NAV/free. Admission implies mandateOK; width and
    cost scope follow bounds/action. These omissions remove no alternatives.
    """
    from ai_choice import _strict_loads

    data = _strict_loads(prompt)
    system = SYSTEM
    if isinstance(data, dict) and "options" in data.get("features", {}):
        options = data["features"]["options"]
        if not isinstance(options, list) or not 1 <= len(options) <= 12:
            raise ValueError("bounded options required")
        relative = all(
            type(o.get("market", {}).get("current_tick")) is int for o in options
        )
        menu = selection_menu(options)
        modern = "as_of" in data["features"]
        fields = dict(OPTION_FIELDS)
        if any("mint_caps_raw" in o.get("size", {}) for o in options):
            fields.update({"mintCapsRaw": ("size", "mint_caps_raw"),
                           "mintMax$": ("size", "mint_ceiling_usd"),
                           "unsignedOnly": ("size", "unsigned_only"),
                           "target$": ("size", "allocation_target_usd"),
                           "old$": ("size", "allocation_old_usd"),
                           "sibling$": ("size", "allocation_sibling_usd"),
                           "caps$": ("size", "allocation_caps_usd")})
        if any(o['action'] == 'TOPUP' for o in options):
            fields.update({'addForecast$': ('economics', 'incremental_forecast_usd'),
                           'grossUSDCmax': ('size', 'topup_gross_usdc'),
                           'target$': ('size', 'allocation_target_usd'),
                           'old$': ('size', 'allocation_old_usd'),
                           'sibling$': ('size', 'allocation_sibling_usd'),
                           'caps$': ('size', 'allocation_caps_usd')})
        if modern:
            fields.update(TEMPORAL_FIELDS)
        columns = {}
        for name, path in fields.items():
            values = []
            for option in options:
                value = option
                for part in path:
                    value = value.get(part) if isinstance(value, dict) else None
                if name in ("life", "proof"):
                    value = _temporal(value, data["features"].get("as_of"), name == "proof")
                elif name.startswith("post") or (modern and name not in (
                    "action", "pair", "news48h", "sources", "ignored", "USDCres", "BTCres", "advisories"
                )):
                    value = _wire_amount(value)
                if relative and name in ("loTick", "hiTick") and value is not None:
                    value -= option["market"]["current_tick"]
                values.append(value)
            if name == "tLast" and all(
                v == o["market"].get("current_tick") for v, o in zip(values, options)
            ):
                continue
            if any(v is not None for v in values):
                column_name = (
                    {"loTick": "dLo", "hiTick": "dHi"}.get(name, name)
                    if relative
                    else name
                )
                columns[column_name] = _column(values)
        wire = {
            "nonce": data["nonce"],
            "N": len(options),
            "menu": list(menu) if len(menu) == 1 else "".join(menu),
            "O": columns,
            "P": _short_portfolio(data["features"]["portfolio"]),
            "D": [],
            "X": None
            if data["history"]["execution_results"] is None
            else [
                [r[k] for k in ("confirmed_at", "success", "paid_wei")]
                for r in data["history"]["execution_results"]
            ],
        }
        if "as_of" in data["features"]:
            wire["now"] = data["features"]["as_of"]
        risk = data["features"]["portfolio"].get("claim_risk_usd")
        if risk is not None and modern:
            wire["P"]["claimRisk$"] = _wire_amount(risk)
        counts = data["history"].get("verified", {}).get("x")
        if counts is not None:
            wire["fillsSubset"] = {
                f"{action}/{asset}": counts[2 * i + j]
                for i, action in enumerate(("OPEN", "CLAIM", "RECENTER"))
                for j, asset in enumerate(("ETH", "cbBTC"))
                if counts[2 * i + j]
            }
        system = SELECTOR_SYSTEM
        # History is newest first. Keep at least the latest decision and fill
        # when available; never remove a live option or a risk field to fit.
        for window in (3, 2, 1, 0):
            if not window:
                # Optional lifetime counts must never crowd out the latest fill.
                if "fillsSubset" not in wire:
                    break
                del wire["fillsSubset"]
                window = 1
            recent = data["history"]["decisions"][:window]
            if recent:
                wire["D"] = [
                    _column([d[k] for d in recent])
                    for k in ("created", "choice", "reason", "pair", "allowed")
                ]
            if wire["X"]:
                wire["X"] = wire["X"][:window]
            prompt = json.dumps(
                _integers(wire),
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            if modern and ("life" in columns or "proof" in columns or len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET):
                try:
                    return _factored(wire, recent)
                except ValueError as error:
                    if str(error) != "AI wire budget":
                        raise
            elif len(system.encode()) + len(prompt.encode()) <= WIRE_BUDGET:
                break
        # A simulated portfolio total is optional. Restore the unknown marker
        # before refusing a menu that previously fit without the estimate.
        if "claimSim$" in wire["P"] and len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET:
            del wire["P"]["claimSim$"]
            wire["P"]["fees"] = None
            prompt = json.dumps(_integers(wire), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        if "unsignedOnly" in columns or "addForecast$" in columns:
            return _factored(wire, recent)
        if not modern:
            return _legacy_selector(wire, columns, system, prompt, options, risk)
        if "life" in columns or "proof" in columns:
            # This schema documents the temporal fields even for small menus.
            # Do not let an old fallback silently omit their meaning.
            return _factored(wire, recent)
        if len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET:
            system, prompt = _factored(wire, recent)
    if len(system.encode("utf-8")) + len(prompt.encode("utf-8")) > WIRE_BUDGET:
        raise ValueError("AI wire budget")
    return system, prompt


def _legacy_selector(wire, columns, system, prompt, options, risk):
    """Preserve the 8354f55 transport for the original admission-summary API.

    This is encoding compatibility only: no caller, mandate or execution rule
    is replaced. Dated raw reports use the strict temporal encoder above.
    """
    if len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET:
        actions = {o.get("action") for o in options}
        if actions == {"OPEN"}:
            system, prompt = _open_fallback(wire, system, options)
        elif actions == {"OPEN", "CLAIM"} and all(
            o.get("economics", {}).get("claim_min_usd") is not None
            for o in options if o.get("action") == "CLAIM"
        ):
            system, prompt = _mixed_fallback(wire, options)
        elif actions <= {"CLAIM", "RECENTER"}:
            for key, raw, digits in (("postETH", "postWei", 18),
                                     ("postUSDC", "postMicroUSDC", 6),
                                     ("postBTC", "postSat", 8)):
                if key in columns:
                    column = columns.pop(key)
                    columns[raw] = _column([
                        _scale(_column_cell(column, i), digits) for i in range(len(options))
                    ])
            if "ds" in columns:
                times = [_column_cell(columns["ds"], i) for i in range(len(options))]
                if all(t == times[0] for t in times):
                    wire["sharedDs"] = times[0]
                    del columns["ds"]
            for key in ("sources", "USDCres", "BTCres"):
                if type(columns.get(key)) is bool:
                    columns[key] = int(columns[key])
            system = SELECTOR_SYSTEM.replace("OPEN=gas;", "").replace("JSON only;exact keys ", "JSON only:")
            prompt = json.dumps(_integers(wire), separators=(",", ":"), allow_nan=False)
    if risk is not None and any(o.get("size", {}).get("risk_left_usd") is not None for o in options):
        wire["P"]["claimSimUsesRisk$"] = _wire_amount(risk)
        enriched = json.dumps(_integers(wire), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        if len(system.encode()) + len(enriched.encode()) <= WIRE_BUDGET:
            prompt = enriched
        else:
            del wire["P"]["claimSimUsesRisk$"]
            wire["P"]["claimRisk~$"] = _wire_amount(str(
                Decimal(str(risk)).quantize(Decimal("0.000001"), rounding=ROUND_CEILING)
            ))
            compact = system.replace("JSON only;exact keys ", "JSON only:")
            columns = wire["O"]
            if isinstance(columns, dict):
                for key in ("sources", "USDCres", "BTCres"):
                    if type(columns.get(key)) is bool:
                        columns[key] = int(columns[key])
                compact = compact.replace("Beat HOLD net of risk/gas;", "Beat HOLD net risk/gas;")
            enriched = json.dumps(_integers(wire), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
            if isinstance(wire["O"], list) and "depth$6" not in compact:
                packed = _tight_mixed(compact, wire)
                if packed is not None:
                    compact, enriched = packed
            if len(compact.encode()) + len(enriched.encode()) <= WIRE_BUDGET:
                system, prompt = compact, enriched
    if len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET:
        raise ValueError("AI wire budget")
    return system, prompt


def _open_fallback(wire, system, options):
    """Share pool columns only on overflow; gas may round UP, never balances."""
    fields = ("ppm", "tick", "dLo", "dHi", "loTick", "hiTick", "tLast", "dt", "at", "ds")
    names = [name for name in fields if isinstance(wire["O"].get(name), (list, dict))]
    rows = [[_column_cell(wire["O"][name], row) for name in names] for row in range(len(options))]
    unique = []
    for row in rows:
        if row not in unique:
            unique.append(row)
    if names and len(unique) < len(rows):
        wire["M"] = {"i": [unique.index(row) for row in rows]}
        for column, name in enumerate(names):
            wire["M"][name] = _column([row[column] for row in unique])
            del wire["O"][name]
        system += "M columns indexed by M.i[row]."
    prompt = json.dumps(_integers(wire), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET:
        costs = []
        for option in options:
            cost = option.get("economics", {}).get("cost_upper_usd")
            costs.append(None if cost is None else _wire_amount(str(
                Decimal(str(cost)).quantize(Decimal("0.00000001"), rounding=ROUND_CEILING))))
        if any(cost is not None for cost in costs):
            wire["O"]["costMax$"] = _column(costs)
        prompt = json.dumps(_integers(wire), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(system.encode()) + len(prompt.encode()) > WIRE_BUDGET:
        system = (
            "JSON only;exact keys nonce,choice,reason;copy nonce."
            'choice="HOLD"|menu[row];menu aligns rows;copy exact token.'
            "reason:OPEN={RISK,ECONOMICS}_OK|MARKET_CALM;"
            "HOLD=RISK_{HIGH,UNKNOWN}|ECONOMICS_BAD|MARKET_UNSTABLE|MANDATE_{STALE,INCOMPLETE}|ERROR."
            "Beat HOLD net of risk/gas;2LP room."
            "O/D:scalar|[row]|v[i[row]];M[M.i[row]]."
            "P $ETH/USDC/cbBTC;D[t,act,why,pair,ok]!=fills;X[t,ok,wei]."
            "post free bounds;dt/ds:tLast|tick/at;dLo/Hi+tick."
            "gas only;yield~;null=?"
        )
    return system, prompt


def _mixed_fallback(wire, options):
    """Original correlated OPEN/CLAIM layout; exact CLAIM economics."""
    costs = []
    for option in options:
        cost = option.get("economics", {}).get("cost_upper_usd")
        if cost is not None and option["action"] == "OPEN":
            cost = _wire_amount(str(Decimal(str(cost)).quantize(
                Decimal("0.00000001"), rounding=ROUND_CEILING)))
        costs.append(cost)
    if any(cost is not None for cost in costs):
        wire["O"]["costMax$"] = _column(costs)
    if [o["action"] for o in options] != ["OPEN"] * (len(options) - 1) + ["CLAIM"]:
        raise ValueError("AI wire budget")
    aliases = {"advisories": "adv#", "sources": "srcOK", "ignored": "ign#",
               "news48h": "news48", "USDCres": "Ures"}
    shared, markets, rows = {}, [], []
    fields = ("pair", "ppm", "tick", "dLo", "dHi", "dt", "yield/day", "reserveUSDC", "postETH", "BTCres")
    columns = wire.pop("O")
    for key in columns:
        if key in fields or key in ("depth$", "costMax$", "claimMin$", "newUSDC", "riskLeft$", "postUSDC", "postBTC", "action"):
            continue
        cells = [_column_cell(columns[key], i) for i in range(len(options))]
        if not all(v == cells[0] for v in cells):
            raise ValueError("AI wire budget")
        shared[aliases.get(key, key)] = cells[0]
    for i in range(len(options)):
        def cell(key, row=i):
            return _column_cell(columns.get(key), row)
        market = [cell(k) for k in fields]
        if type(market[-1]) is bool:
            market[-1] = int(market[-1])
        if market not in markets:
            markets.append(market)
        rows.append([markets.index(market), cell("depth$"), _scale(cell("costMax$"), 8), _scale(cell("newUSDC"), 6),
                     _scale(cell("riskLeft$"), 6), _scale(cell("postUSDC"), 6), _scale(cell("postBTC"), 8)])
    wire.update(R=shared, M=markets, O=rows, claimLoUSD=_column_cell(columns["claimMin$"], len(options) - 1))
    system = (
        "JSON nonce,choice,reason only;copy nonce;"
        'choice="HOLD"|menu[row];menu aligns rows;copy exact token.'
        "act:{RISK,ECONOMICS}_OK|MARKET_CALM;"
        "HOLD=RISK_{HIGH,UNKNOWN}|ECONOMICS_BAD|MARKET_UNSTABLE|MANDATE_{STALE,INCOMPLETE}|ERROR."
        "Beat HOLD net risk/gas;2LP room."
        "M:pair,ppm,tick,dLo,dHi,dt,yield/day,reserveU,postE,BresChk;O:M#,depth$,costMax1e-8$,newU6,riskLeft$6,postU6,postSat;6=micro;"
        "P E/U/B=ETH/USDC/cbBTC;D[t,act,why,pair,ok]!=fills;X[t,ok,wei]."
        "post free;dt/ds:tLast|tick/at;dLo/Hi+tick."
        "OPEN=gas;yield~;null=?"
    )
    prompt = json.dumps(_integers(wire), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(system.encode()) + len(prompt) > WIRE_BUDGET:
        packed = _tight_mixed(system, wire)
        if packed is None:
            raise ValueError("AI wire budget")
        return packed
    return system, prompt


def _tight_mixed(system, wire):
    markets, rows, shared = wire["M"], wire["O"], wire["R"]
    pairs = {"ETH/USDC": "E/U", "USDC/cbBTC": "U/B"}
    if not all(m[0] in pairs for m in markets) or not all(
        isinstance(r[-1], list) and len(r[-1]) == 2 and r[-1][0] == 0
        and r[-1][1] is not None for r in rows[:-1]
    ):
        return None
    for row in rows[:-1]:
        row[-1] = row[-1][1]
    system = system.replace("postSat;", "postSat(OPEN 0..x);")
    for market in markets:
        market[0] = pairs[market[0]]
    for key in ("srcOK", "Ures"):
        if type(shared.get(key)) is bool:
            shared[key] = int(shared[key])
    for row in rows:
        row[1] = _scale(row[1], 6)
    wire["claimLoUSD"] = _wire_amount(wire["claimLoUSD"])
    system = system.replace("depth$,", "depth$6,")
    prompt = json.dumps(_integers(wire), separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return system, prompt


def _scale(value, digits):
    if value is None:
        return None
    if isinstance(value, list):
        return [_scale(x, digits) for x in value]
    with localcontext() as ctx:
        ctx.prec = len(str(value)) + digits + 5
        return _wire_amount(str(Decimal(str(value)).scaleb(digits)))


def _column_cell(column, row):
    if isinstance(column, dict):
        return column["v"][column["i"][row]]
    return column[row] if isinstance(column, list) else column


def _column(values):
    if all(v == values[0] for v in values) and not isinstance(values[0], (dict, list)):
        return values[0]
    unique = []
    for value in values:
        if value not in unique:
            unique.append(value)
    indexed = {"v": unique, "i": [unique.index(v) for v in values]}
    return min(
        (values, indexed), key=lambda v: len(json.dumps(v, separators=(",", ":")))
    )


def _wire_amount(value):
    """Use JSON numbers only if their decimal spelling preserves the exact bound."""
    if isinstance(value, list):
        return [_wire_amount(v) for v in value]
    if not isinstance(value, str):
        return value
    number = Decimal(value)
    if number == number.to_integral_value():
        return int(number)
    floating = float(number)
    return floating if Decimal(str(floating)) == number else value


def _integers(value):
    """Integral JSON numbers need no decimal suffix; never round fractions."""
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, dict):
        return {k: _integers(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_integers(v) for v in value]
    return value


def _short_portfolio(portfolio):
    names = {
        "principal_usd": "NAV",
        "weights": "weights",
        "free_usd": "free",
        "lp_principal_usd": "LP",
        "position_count": "n",
        "unclaimed_fees_usd": "fees",
        "claim_sim_usd": "claimSim$",
    }
    free = list(portfolio["free_usd"].values())
    totals = [portfolio["principal_usd"], portfolio["lp_principal_usd"], *free]
    redundant_lp = all(v is not None for v in totals) and (
        Decimal(str(totals[0])) == sum(Decimal(str(v)) for v in totals[1:])
    )
    return {
        names[k]: [v.get(s) for s in ("ETH", "USDC", "cbBTC")]
        if k in ("weights", "free_usd")
        else v
        for k, v in portfolio.items()
        if k != "claim_risk_usd" and (k != "lp_principal_usd" or not redundant_lp)
    }


class ProviderFailure(ValueError):
    """Fixed, payload-free provider diagnostic; never store upstream details."""

    CATEGORIES = frozenset((
        "http_auth", "http_quota", "http_rate", "http_request", "http_server",
        "http_other", "model", "finish", "envelope", "oversize", "timeout", "transport",
    ))

    def __init__(self, category):
        if category not in self.CATEGORIES:
            raise ValueError("invalid provider category")
        self.category = category
        super().__init__(category)


def _http_category(status):
    if status in (401, 403):
        return "http_auth"
    if status == 402:
        return "http_quota"
    if status == 429:
        return "http_rate"
    if 400 <= status < 500:
        return "http_request"
    if 500 <= status < 600:
        return "http_server"
    return "http_other"


class DeepSeek:
    HOST = HOST
    PATH = PATH
    TIMEOUT = TIMEOUT
    MAX_RESPONSE = MAX_RESPONSE
    FOLLOW_REDIRECTS = FOLLOW_REDIRECTS
    MODEL = MODEL
    FINISH_REASON = FINISH_REASON
    MAX_TOKENS = MAX_TOKENS

    def __init__(self, key):
        if not isinstance(key, str) or not key:
            raise ValueError("explicit key required")
        self.__key = key

    def __repr__(self):
        return "DeepSeek(key=***)"

    def __call__(self, prompt, *, system=SYSTEM):
        if not isinstance(prompt, str) or not prompt or len(prompt) > MAX_PROMPT:
            raise ValueError("bounded prompt required")
        body = json.dumps(
            {
                "model": self.MODEL,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                "stream": False,
                "temperature": 0,
                "max_tokens": self.MAX_TOKENS,
                "thinking": {"type": "disabled"},
                "response_format": {"type": "json_object"},
            },
            separators=(",", ":"),
        ).encode()
        try:
            raw = self._request(body)
        except TimeoutError:
            raise ProviderFailure("timeout") from None
        except (OSError, http.client.HTTPException):
            raise ProviderFailure("transport") from None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError):
            raise ProviderFailure("envelope") from None
        if not isinstance(data, dict):
            raise ProviderFailure("envelope")
        if data.get("model") != self.MODEL:
            raise ProviderFailure("model")
        choices = data.get("choices")
        if not isinstance(choices, list) or len(choices) != 1:
            raise ProviderFailure("envelope")
        choice = choices[0]
        if not isinstance(choice, dict):
            raise ProviderFailure("envelope")
        if choice.get("finish_reason") != self.FINISH_REASON:
            raise ProviderFailure("finish")
        message = choice.get("message")
        if not isinstance(message, dict) or not isinstance(message.get("content"), str):
            raise ProviderFailure("envelope")
        return message["content"]

    def _request(self, body):
        conn = http.client.HTTPSConnection(self.HOST, 443, timeout=self.TIMEOUT)
        try:
            conn.request(
                "POST",
                self.PATH,
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + self.__key,
                    "Accept": "application/json",
                },
            )
            resp = conn.getresponse()
            if resp.status != 200:
                raise ProviderFailure(_http_category(resp.status))
            raw = resp.read(self.MAX_RESPONSE + 1)
            if len(raw) > self.MAX_RESPONSE:
                raise ProviderFailure("oversize")
            return raw
        finally:
            conn.close()
