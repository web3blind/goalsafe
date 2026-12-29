"""Deterministic pre-request representation, never an execution/risk approval."""
from decimal import Decimal as D

PAIRS = ('ETH/USDC', 'USDC/cbBTC')
OBJECTIVES = (D('.2'), D('.8'))


def number(value):
    if value is None or isinstance(value, bool):
        raise ValueError('menu economics unknown')
    n = D(str(value))
    if not n.is_finite() or n < 0:
        raise ValueError('menu economics invalid')
    return n


def representative(options, *, limit=12):
    """Keep both size directions of EVERY pair and any CLAIM comparator.

    Cost is an upper bound; one-day fee yield is only a forecast. Ranking does
    not declare a positive return or authorize a trade. HOLD is always available
    in the reply protocol. Missing forecast is retained as unknown, never zero.
    Original option indices and values are returned untouched.
    """
    buckets, facts = {}, {}
    for o in options:
        pair, action = o['market']['pair'], o['action']
        if pair not in PAIRS:
            raise ValueError('menu pair')
        cost = number(o['economics']['cost_upper_usd'])
        if action == 'CLAIM':
            net = number(o['economics']['claim_min_usd']) - cost
            facts[o['index']] = {'cost': cost, 'net': net, 'direction': 'CLAIM'}
            buckets.setdefault((pair, 'CLAIM'), []).append(o)
            continue
        if action == 'TOPUP':
            economic = o['economics']
            increment = economic.get('incremental_forecast_usd')
            net = None if increment is None else number(increment) - cost
            facts[o['index']] = {'cost': cost, 'net': net, 'direction': 'TOPUP'}
            buckets.setdefault((pair, 'TOPUP'), []).append(o)
            continue
        if action != 'RECENTER':
            raise ValueError('menu unsupported action')
        size = o['size']
        target, old, sibling = (number(size[k]) for k in
            ('allocation_target_usd', 'allocation_old_usd', 'allocation_sibling_usd'))
        # A requested objective is not the funded replacement. Tight token caps
        # may canonicalize several large targets into the same smaller action.
        funded = number(size.get('mint_ceiling_usd', target))
        if funded > target:
            raise ValueError('menu funded size exceeds target')
        direction = 'decrease' if funded < old else 'increase' if funded > old else 'unchanged'
        total = funded + sibling
        if not total or target > 40 or target + sibling > 50 or total > 50:
            raise ValueError('menu allocation caps')
        rate = o['market'].get('fee_yield_per_day')
        net = None if rate is None else funded * number(rate) - cost
        facts[o['index']] = {'cost': cost, 'net': net, 'direction': direction,
                            'share': funded / total}
        buckets.setdefault((pair, direction), []).append(o)
    selected, roles = {}, {}
    for pair in PAIRS:
        for direction, goal in (('decrease', OBJECTIVES[0]), ('increase', OBJECTIVES[-1])):
            rows = buckets.get((pair, direction), [])
            if not rows:
                if any(o['action'] == 'RECENTER' and o['market']['pair'] == pair for o in options):
                    raise ValueError('menu missing pair/direction')
                continue
            # Nearest allocation objective first, then best known forecast net,
            # upper cost and source index. Never compare unknown as a zero return.
            best = min(rows, key=lambda o: (
                abs(facts[o['index']]['share'] - goal),
                facts[o['index']]['net'] is None,
                -(facts[o['index']]['net'] or D(0)),
                facts[o['index']]['cost'], o['index']))
            selected[best['index']] = best
            roles[best['index']] = f'{pair}:{direction}:weight={goal}'
        topups = buckets.get((pair, 'TOPUP'), [])
        if topups:
            best = min(topups, key=lambda o: (facts[o['index']]['net'] is None,
                -(facts[o['index']]['net'] or D(0)), facts[o['index']]['cost'], o['index']))
            selected[best['index']] = best
            roles[best['index']] = f'{pair}:TOPUP-incremental-comparator'
        claims = buckets.get((pair, 'CLAIM'), [])
        if claims:
            best = max(claims, key=lambda o: (facts[o['index']]['net'], -o['index']))
            selected[best['index']] = best
            roles[best['index']] = f'{pair}:CLAIM-comparator'
    if len(selected) > limit:
        raise ValueError('menu representation exceeds limit')
    audit = {'policy': 'pair-directions-objectives-net-v1',
             'objectives': list(map(str, OBJECTIVES)),
             'horizon_days': 1, 'forecast_not_earnings': True,
             'objective_basis': 'funded_mint_ceiling/(funded_mint_ceiling+sibling),not_total_NAV',
             'forecast_basis': 'funded_mint_ceiling_times_yield_minus_cost,not_minimum_return',
             'hold_net_usd': '0', 'hold_basis': 'no_new_action_cashflow,not_zero_future_LP_fees',
             'selected': roles, 'excluded': [], 'comparisons': []}
    for o in options:
        index = o['index']; fact = facts[index]
        if index not in selected:
            same_role = [i for i in selected if
                selected[i]['market']['pair'] == o['market']['pair'] and
                facts[i]['direction'] == fact['direction']]
            audit['excluded'].append({'index': index,
                'reason': 'unchanged_size_not_directional' if fact['direction'] == 'unchanged'
                          else 'ranked_behind_representative',
                'representative_index': same_role[0] if same_role else None,
                'rank_order': 'objective_distance,known_forecast,forecast_net_desc,cost,index',
                'pair': o['market']['pair'], 'direction': fact['direction']})
        claims = buckets.get((o['market']['pair'], 'CLAIM'), [])
        claim_net = max((facts[c['index']]['net'] for c in claims), default=None)
        net = fact['net']
        audit['comparisons'].append({'index': index, 'cost_upper_usd': str(fact['cost']),
            'forecast_net_usd': None if net is None else str(net),
            'claim_net_min_usd': None if claim_net is None else str(claim_net),
            'vs_hold': 'unknown' if net is None else 'above' if net > 0 else 'not_above',
            'vs_claim': 'unknown' if net is None or claim_net is None else
                        'above' if net > claim_net else 'not_above'})
    return [selected[i] for i in sorted(selected)], audit
