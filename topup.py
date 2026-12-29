"""USDC-only TOPUP of an incumbent salt; no range change or execution authority.

The planner admits only independently quoted increments. Incumbent carry and
unconfirmed balances never fund the leg or its incremental economic benefit.
"""
from copy import deepcopy
from dataclasses import dataclass
from decimal import Context, localcontext
from decimal import Decimal as D
from fractions import Fraction
from math import isqrt
import re

import decision
import entry
import inventory
import oracle_check as oc
import portfolio
import rebalance
import recenter_quote
import recenter_swap
import reconciliation as rec
import servicing
import shadow
import valuation

SIZES = (1_600_000, 3_000_000, 6_000_000, 8_000_000)
DIAGNOSTICS = frozenset({
    'topup_position_off_reference', 'topup_oracle_check_unavailable', 'topup_oracle_rejected',
    'topup_confirmed_capital_required', 'topup_documented_usdc_exhausted',
    'topup_incremental_forecast_unknown', 'topup_no_incremental_benefit',
    'topup_position_or_portfolio_cap', 'topup_option_evidence_unavailable',
    'topup_settlement_fee_schema_unverified', 'topup_outside_existing_range',
    'topup_action_cooldown', 'topup_portfolio_risk_veto',
})


def public_diagnostics(rows):
    """Allowlisted action/pair/reason only; never raw provider text or identities."""
    if not isinstance(rows, list):
        return []
    unique = {(r.get('pair'), r.get('reason')) for r in rows if isinstance(r, dict)
              and r.get('action') == 'TOPUP' and r.get('pair') in ('ETH/USDC', 'USDC/cbBTC')
              and r.get('reason') in DIAGNOSTICS}
    return [{'action': 'TOPUP', 'pair': pair, 'reason': reason} for pair, reason in sorted(unique)]


class Refusal(ValueError):
    """Stable pre-AI reason, not a financial or execution permission."""


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def is_call(data):
    return isinstance(data, str) and data[:10] == shadow.encode(shadow.ALLOC)[:10]


@dataclass(frozen=True)
class Plan:
    salt: str
    row: dict
    words: tuple
    prior: list

    @property
    def operation(self):
        return 'allocate'

    @property
    def params(self):
        return (*self.words[2:4],bool(self.words[4]),*self.words[5:])

    @property
    def leg(self):
        values = list(self.words)
        values[0:2] = [self.row['pool_id'], self.salt]
        values[4] = bool(values[4])
        return dict(zip(rec.LEG_FIELDS, values))

    @property
    def gross_usdc(self):
        source = 0 if self.words[4] else 1
        return self.words[5] + self.words[8 + source]


def decode(candidate, inv, manager, operator):
    """A single canonical allocate leg matching the entire incumbent identity."""
    data = candidate.get('calldata')
    require(candidate.get('action') == 'TOPUP' and is_call(data), 'topup_action_selector_mismatch')
    require(type(candidate.get('principal')) is int and candidate['principal'] == 0,
            'topup_external_principal_prohibited')
    require(len(data) == 10 + 13*64, 'topup_single_leg_required')
    try:
        raw = tuple(int(data[i:i+64], 16) for i in range(10, len(data), 64))
    except ValueError:
        raise Refusal('topup_invalid_abi') from None
    require(raw[:2] == (32, 1), 'topup_noncanonical_array')
    w = list(raw[2:])
    w[2], w[3] = (inventory.narrow_signed(n, 24) for n in w[2:4])
    require(w[4] in (0, 1) and 0 < w[5] < 2**128 and 0 < w[6] < 2**160
            and 0 < w[7] < 2**128 and all(0 < n < 2**256 for n in w[8:10])
            and 0 < w[10] < 2**128, 'topup_invalid_leg')
    require(shadow.encode(shadow.ALLOC, 32, 1, *w) == data, 'topup_noncanonical_abi')
    salt = '0x'+format(w[1], '064x')
    rows = [r for r in inv['positions'] if r['salt'] == salt]
    require(len(rows) == 1, 'topup_existing_salt_required')
    row = rows[0]
    servicing._context(manager, operator, inv)
    position = servicing._position(row)
    servicing.maintenance.build_claim_fees(servicing._context(manager, operator, inv), position, salt=salt)
    require((w[0], w[2], w[3]) == (int(row['pool_id'], 16), row['tick_lower'], row['tick_upper']),
            'topup_range_or_pool_changed')
    pair = (row['currency0'], row['currency1'])
    require(pair in ((oc.ZERO, rec.USDC), (rec.USDC, valuation.TOKENS['cbBTC']))
            and row['hooks'] == oc.ZERO, 'topup_unsupported_pair')
    source = 0 if w[4] else 1
    require(pair[source] == rec.USDC and w[8+1-source] <= w[7],
            'topup_preexisting_volatile_prohibited')
    require(int(row['liquidity']) + w[10] < 2**128, 'topup_liquidity_overflow')
    return Plan(salt, deepcopy(row), tuple(w), deepcopy(inv['positions']))


def off_reference_rpc_error(method, params, error):
    """Preserve one known oracle revert, never matching arbitrary RPC messages."""
    return (method == 'eth_call' and isinstance(params, list) and len(params) == 2
        and isinstance(params[0], dict) and params[0].get('to') == shadow.ORACLE
        and isinstance(params[0].get('data'), str)
        and params[0]['data'].startswith(shadow.encode(shadow.CHECK)[:10])
        and isinstance(error, dict) and type(error.get('code')) is int and error['code'] == 3
        and isinstance(error.get('data'), str)
        and re.fullmatch(r'0x4060b71c(?:[0-9a-fA-F]{64})*', error['data']) is not None)


def oracle_gate(read, manager, head, row):
    """Check the actual incumbent ticks BEFORE any menu/model request.

    PositionOffReference is not a request for a new range. An unknown transport
    failure is reported separately; neither case can authorize a candidate.
    """
    pin = entry._pin(head)
    pool = next(p for p in read._pools(manager, pin) if p['pool_id'] == row['pool_id'])
    require(not pool['key'][4], 'topup_hooked_pool')
    try:
        answer = read._view(shadow.ORACLE, shadow.CHECK, pin, *pool['key'],
                            1, 0, 0, row['tick_lower'], row['tick_upper'])
    except (ValueError, OSError) as exc:
        text = str(exc)
        reason = ('topup_position_off_reference' if '4060b71c' in text.lower()
                  or 'PositionOffReference' in text or 'POSITION_OFF_REFERENCE' in text
                  else 'topup_oracle_check_unavailable')
        raise Refusal(reason) from None
    require(answer == [1], 'topup_oracle_rejected')
    return pool


def capital_bound(plan, available):
    require(type(available) is int and available >= 0, 'topup_confirmed_capital_required')
    require(0 < plan.gross_usdc <= available, 'topup_documented_usdc_exhausted')
    return available - plan.gross_usdc


def exposure(plan, value):
    """Bound the increment without treating existing LP principal as funding."""
    old = next(p for p in value['positions'] if p['salt'] == plan.salt)
    require(tuple(old['symbols']) in rebalance.PAIRS, 'topup_unsupported_pair')
    prices = [D(value['assets'][s]['price_usd']) / 10**valuation.DECIMALS[s] for s in old['symbols']]
    require(all(p.is_finite() and p > 0 for p in prices), 'topup_unusable_prices')
    increment = max(sum(D(n)*p for n,p in zip(plan.words[8:10], prices)),
                    D(plan.gross_usdc)*D(value['assets']['USDC']['price_usd'])/10**6)
    old_value = D(old['principal_usd'])
    sibling = portfolio.lp(value)-old_value
    require(0 < increment and old_value + increment <= 40 and old_value + sibling + increment <= 50,
            'topup_position_or_portfolio_cap')
    source = 0 if plan.words[4] else 1
    require(plan.gross_usdc <= int(value['assets']['USDC']['free_raw']), 'topup_usdc_balance_insufficient')
    require(plan.words[8+1-source] <= plan.words[7], 'topup_fee_funding_prohibited')
    return increment, old_value, sibling


def incremental_economics(plan, value, *, rate, forecast, gas_usd, policy):
    """Forecast is same-range/increment evidence, never incumbent fee proceeds."""
    require(isinstance(forecast, dict) and forecast.get('source') == 'pinned_in_range_fee_growth'
            and forecast.get('block_hash') == value['block_hash']
            and tuple(forecast.get('range', ())) == plan.words[2:4]
            and forecast.get('reason_codes') == []
            and forecast.get('reference_liquidity') == plan.words[-1]
            and forecast.get('pool_id') == plan.row['pool_id']
            and len(forecast.get('samples', ())) >= 5,
            'topup_incremental_forecast_unknown')
    samples = forecast['samples']
    require(all(isinstance(s, dict) and type(s.get('block')) is int
                and type(s.get('timestamp')) is int and isinstance(s.get('block_hash'), str)
                and re.fullmatch(r'0x[0-9a-f]{64}', s['block_hash']) for s in samples)
            and all(a['block'] < b['block'] and 0 < b['timestamp']-a['timestamp'] <= 1200
                    for a,b in zip(samples,samples[1:]))
            and samples[-1]['block'] == value['block'] and samples[-1]['block_hash'] == value['block_hash']
            and samples[-1]['timestamp'] == value['block_timestamp']
            and 3600 <= samples[-1]['timestamp']-samples[0]['timestamp'] <= 3660,
            'topup_incremental_forecast_unknown')
    require(not isinstance(rate, bool) and rate is not None, 'topup_incremental_forecast_unknown')
    rate = D(rate)
    require(rate.is_finite() and rate > 0 and D(forecast.get('fee_yield_per_day', -1)) == rate,
            'topup_incremental_forecast_unknown')
    old = next(p for p in value['positions'] if p['salt'] == plan.salt)
    # Use the signed MINIMUM increment, not the incumbent or desired-token ceiling.
    dollars = [D(value['assets'][s]['price_usd']) / 10**valuation.DECIMALS[s] for s in old['symbols']]
    endpoints = (int(old['sqrt_price_x96']), plan.words[6])
    ratio = Fraction(dollars[0]) / Fraction(dollars[1]) * 2**192
    reference = isqrt(ratio.numerator // ratio.denominator)
    points = [*endpoints, *[x for x in (reference, reference+1) if min(endpoints) <= x <= max(endpoints)]]
    floor = min(sum(D(n)*p for n,p in zip(
        valuation.principal_amounts(plan.words[-1], *plan.words[2:4], sqrt), dollars)) for sqrt in points)
    cost = recenter_swap.cost_bound(plan.words[5], plan.words[7],
                (plan.row['currency0'], plan.row['currency1']), value, gas_usd)
    benefit = floor*rate*policy.horizon_days
    require(cost <= policy.max_operation_cost_usd
            and benefit > cost*max(D(1), policy.cost_multiple), 'topup_no_incremental_benefit')
    return {'incremental_principal_floor_usd': str(floor), 'incremental_forecast_usd': str(benefit),
            'cost_upper_usd': str(cost), 'forecast_net_usd': str(benefit-cost),
            'incumbent_carry_counted_usd': '0', 'forecast_not_earnings': True}


def prepare(manager, operator, *, now, history, salt, amount, read, head,
            gas_cost_usd=None, min_amount_out=None):
    with localcontext(Context(prec=200)):
        return _prepare(manager,operator,now=now,history=history,salt=salt,amount=amount,
            read=read,head=head,gas_cost_usd=gas_cost_usd,min_amount_out=min_amount_out)


def _prepare(manager, operator, *, now, history, salt, amount, read, head,
            gas_cost_usd=None, min_amount_out=None):
    h = deepcopy(history)
    servicing._check(manager, operator, now, h)
    require(not h['risk_stop'], 'topup_portfolio_risk_veto')
    require(h['valuation']['block_hash'] == head['hash'] and h['valuation']['block'] == int(head['number'], 16)
            and 0 <= now-int(head['timestamp'],16) <= 120, 'topup_stale_pin')
    policy = h['policy']
    require(h['last_run_at'] is None or now-h['last_run_at'] >= max(3600,policy.cooldown_seconds),
            'topup_action_cooldown')
    inv, value = h['inventory'], h['valuation']
    portfolio.bind(value, inv)
    row = next(r for r in inv['positions'] if r['salt'] == salt)
    obs = next(o for o in servicing._observations(h, now) if o.salt == salt)
    require(now-max(obs.last_action_at,row['opened_at']) >= max(3600,policy.cooldown_seconds),
            'topup_action_cooldown')
    pool = next(p for p in h['pools'] if p.pool_id == row['pool_id'])
    require(row['tick_lower'] <= row['current_tick'] < row['tick_upper'], 'topup_outside_existing_range')
    prices = {s:D(a['price_usd']) for s,a in value['assets'].items()}
    decision._validate(policy,h['pools'],int(head['timestamp'],16),())
    require(decision._pool_eligible(pool,value,policy,prices), 'topup_pool_risk_veto')
    registered = oracle_gate(read,manager,head,row)
    state = read._state(registered,head)
    require(state['tick'] == row['current_tick'] and int(state['sqrt_price_x96']) == pool.sqrt_price_x96,
            'topup_quote_state_mismatch')
    require(type(amount) is int and amount in SIZES, 'topup_unsupported_size')
    q = recenter_quote.quote(read,registered,state,head,row['tick_lower'],row['tick_upper'],amount)
    volatile = pool.token1 if pool.token0 == 'USDC' else pool.token0
    oracle_value = Fraction(amount)*Fraction(prices['USDC'])/10**6*Fraction(999,1000)*10**valuation.DECIMALS[volatile]/Fraction(prices[volatile])
    q['min_amount_out'] = max(q['min_amount_out'], -(-oracle_value.numerator//oracle_value.denominator))
    gas = pool.operation_cost_usd if gas_cost_usd is None else D(gas_cost_usd)
    if min_amount_out is not None:
        require(type(min_amount_out) is int and min_amount_out >= q['min_amount_out'], 'topup_minout_weakened')
        q['min_amount_out'] = min_amount_out
    require(q['quoted_amount_out'] >= q['min_amount_out'], 'topup_quote_below_minimum')
    available = h.get('_topup_controlled_usdc_raw')
    require(type(available) is int and available > amount, 'topup_confirmed_capital_required')
    old = next(p for p in value['positions'] if p['salt'] == salt)
    sibling = portfolio.lp(value)-D(old['principal_usd'])
    target = min(D(40)-D(old['principal_usd']), D(50)-portfolio.lp(value),
                 D(available)*prices['USDC']/10**6, pool.depth_usd*policy.max_depth_fraction-D(old['principal_usd']))
    require(target > 0, 'topup_position_or_portfolio_cap')
    # mint_budget's swap branch credits NO released principal or old volatile idle.
    sizing_value = deepcopy(value)
    sizing_value['assets']['USDC']['free_raw'] = str(min(available,int(value['assets']['USDC']['free_raw'])))
    sized = rebalance.mint_budget(sizing_value,row,(row['tick_lower'],row['tick_upper']),target,swap=q)
    words = (int(row['pool_id'],16),int(salt,16),row['tick_lower'],row['tick_upper'],int(q['zero_for_one']),
             amount,q['swap_price_limit'],q['min_amount_out'],*sized['caps'],sized['min_liquidity'])
    candidate = {'action':'TOPUP','reason':'incremental_carry_after_costs','block':value['block'],
        'block_hash':head['hash'],'calldata':shadow.encode(shadow.ALLOC,32,1,*words),'principal':0,
        'execution_authorized':False,'postconditions_verified':False}
    plan = decode(candidate,inv,manager,operator)
    capital_bound(plan,available)
    increment, old_usd, other = exposure(plan,value)
    heads = read._history(head)
    states = [read._state(registered, header) for header in heads]
    portfolio.liquidity_history(states)
    rate, forecast = read._range_forecast(manager, operator, registered, heads, states,
        (row['tick_lower'], row['tick_upper']), words[-1], value)
    require(isinstance(forecast,dict), 'topup_incremental_forecast_unknown')
    candidate['economics'] = incremental_economics(plan,value,rate=rate,
                forecast=forecast,gas_usd=gas,policy=policy)
    candidate['allocation'] = {'old_principal_usd':str(old_usd),'increment_ceiling_usd':str(increment),
        'target_usd':str(old_usd+increment),'sibling_principal_usd':str(other),'pair_cap_usd':'40','total_cap_usd':'50'}
    candidate['expected_postconditions'] = dict(salt=salt,pool_id=row['pool_id'],
        tick_lower=row['tick_lower'],tick_upper=row['tick_upper'],opened_at=row['opened_at'],
        min_liquidity=words[-1],amount0_desired=words[8],amount1_desired=words[9],
        max_usdc_debit_raw=plan.gross_usdc,swap_amount_in=amount,min_amount_out=words[7],
        other_positions_unchanged=True)
    return candidate


def options(manager,operator,*,now,history,read,head):
    offered, diagnostics = [], []
    for salt in sorted(history.get('positions',{})):
        row = next(r for r in history['inventory']['positions'] if r['salt'] == salt)
        try:
            oracle_gate(read, manager, head, row)
        except Refusal as exc:
            diagnostics.append({'action':'TOPUP','salt':salt,'reason':str(exc)})
            continue
        except (ValueError, KeyError, TypeError, StopIteration, AttributeError, OSError):
            diagnostics.append({'action':'TOPUP','salt':salt,'reason':'topup_oracle_check_unavailable'})
            continue
        for amount in SIZES:
            try:
                offered.append(prepare(manager,operator,now=now,history=history,salt=salt,
                                       amount=amount,read=read,head=head))
            except Refusal as exc:
                diagnostics.append({'action':'TOPUP','salt':salt,'swap_amount_in':amount,'reason':str(exc)})
            except (ValueError, KeyError, TypeError, ArithmeticError, StopIteration, AttributeError, OSError):
                diagnostics.append({'action':'TOPUP','salt':salt,'swap_amount_in':amount,
                                    'reason':'topup_option_evidence_unavailable'})
    pairs = {r['salt']: '/'.join(r['symbols']) for r in history['valuation']['positions']}
    for row in diagnostics:
        row['pair'] = pairs[row['salt']]
    return offered, diagnostics
