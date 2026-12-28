"""bounded portfolio unsigned allocation sizing; no execution authority or future-fee credit.

Token maxima, not swap amounts or minLiquidity, select replacement size. The
caller must independently bind oracle, inventory, fee protections and economics.
This module deliberately does not manufacture an inclusion proof.
"""
from decimal import ROUND_FLOOR
from decimal import Decimal as D

import decision
import valuation

PAIRS = (('ETH', 'USDC'), ('USDC', 'cbBTC'))
PAIR_CAP = D(40)
TOTAL_CAP = D(50)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decimal(value):
    require(not isinstance(value, bool), 'invalid allocation number')
    n = D(value)
    require(n.is_finite() and n >= 0, 'invalid allocation number')
    return n


def targets(weights, total=TOTAL_CAP):
    """Weights are portfolio objectives, not permission to exceed either cap."""
    require(set(weights) == set(PAIRS), 'both target pairs required')
    amounts = {p: decimal(weights[p]) for p in PAIRS}
    require(sum(amounts.values()) == 1, 'target weights must sum to one')
    total = decimal(total)
    require(total <= TOTAL_CAP, 'aggregate target cap')
    result = {p: total*w for p, w in amounts.items()}
    require(max(result.values()) <= PAIR_CAP, 'pair target cap')
    return result


def sizes(value, salt, target):
    """Alternatives for ONE action, not concurrent promises of idle capital.

    Includes reduction and expansion toward both-pair targets. Principal released
    by another position is never available to this action before settlement.
    """
    rows = value['positions']
    require(1 <= len(rows) <= 2 and len({r['salt'] for r in rows}) == len(rows),
            'unique portfolio required')
    pairs = [tuple(r['symbols']) for r in rows]
    require(all(p in PAIRS for p in pairs) and len(set(pairs)) == len(pairs),
            'unsupported or duplicate pair')
    row, = [r for r in rows if r['salt'] == salt]
    pair = tuple(row['symbols'])
    require(set(target) == set(PAIRS), 'both pair targets required')
    goals = {p: decimal(target[p]) for p in PAIRS}
    require(max(goals.values()) <= PAIR_CAP and sum(goals.values()) <= TOTAL_CAP,
            'invalid portfolio target')
    old = decimal(row['principal_usd'])
    other = sum((decimal(r['principal_usd']) for r in rows if r['salt'] != salt), D(0))
    # Only current idle and this position's released PRINCIPAL can fund a leg.
    idle = sum((decimal(value['assets'][s]['free_raw']) *
                decimal(value['assets'][s]['price_usd']) / 10**valuation.DECIMALS[s]
                for s in pair), D(0))
    maximum = min(PAIR_CAP, max(D(0), TOTAL_CAP-other), old+idle)
    goal = min(goals[pair], maximum)
    alternatives = {goal, min(old, maximum), (min(old, maximum)+goal)/2}
    return tuple(sorted(n for n in alternatives if n > 0))


def mint_budget(value, row, band, target_usd, *, swap=None, protected=None):
    """Bound mint independently of optional exact-input swap, at pinned price.

    Available inventory excludes protected net fees and uses no hypothetical
    proceeds from siblings. A swap quote grants only minOut, never expectedOut.
    Returns a PINNED sizing result, not a proof over all inclusion outcomes.
    """
    rows = value['positions']
    require(1 <= len(rows) <= 2 and len({r['salt'] for r in rows}) == len(rows)
            and len({tuple(r['symbols']) for r in rows}) == len(rows)
            and all(tuple(r['symbols']) in PAIRS for r in rows),
            'unique supported portfolio required')
    old, = [r for r in rows if r['salt'] == row['salt']]
    symbols = tuple(old['symbols'])
    require(symbols in PAIRS and tuple(valuation.TOKENS[s] for s in symbols) ==
            (row['currency0'], row['currency1']), 'unsupported allocation pair')
    target = decimal(target_usd)
    sibling = sum((decimal(r['principal_usd']) for r in value['positions']
                   if r['salt'] != row['salt']), D(0))
    require(0 < target <= PAIR_CAP and sibling+target <= TOTAL_CAP, 'allocation caps')
    protected = {} if protected is None else protected
    require(set(protected) <= set(symbols), 'unrelated fee protection')
    available = []
    prices = []
    for i, symbol in enumerate(symbols):
        free = value['assets'][symbol]['free_raw']
        principal = old['principal_raw'][i]
        fee = protected.get(symbol, 0)
        require(type(fee) is int and fee >= 0, 'invalid protected fees')
        # Swaps use the sufficient no-burn-credit funding envelope. Released
        # principal and new fees remain surplus, never a promise to fund caps.
        raw = int(free)+(int(principal) if swap is None else 0)-fee
        require(raw >= 0, 'protected fees unavailable')
        available.append(raw)
        price = decimal(value['assets'][symbol]['price_usd'])/10**valuation.DECIMALS[symbol]
        require(price > 0, 'unusable allocation price')
        prices.append(price)
    x = int(old['sqrt_price_x96'])
    endpoints = [x]
    if swap is not None:
        direction, amount, minimum, limit = (swap[k] for k in
            ('zero_for_one', 'swap_amount_in', 'min_amount_out', 'swap_price_limit'))
        require(type(direction) is bool and all(type(n) is int and 0 < n < 2**128
                for n in (amount, minimum)) and type(limit) is int, 'invalid swap sizing')
        source = 0 if direction else 1
        require((limit < x if direction else x < limit), 'invalid price direction')
        available[source] -= amount
        # Documented-USDC moves cannot credit any preexisting volatile idle.
        # Only this exact swap's guaranteed output can fund the volatile mint;
        # burn principal, earned fees and unattributed inventory remain surplus.
        available[1-source] = minimum
        require(min(available) >= 0, 'swap funding unavailable')
        endpoints.append(limit)
    require(all(valuation.sqrt_at_tick(band[0]) < p < valuation.sqrt_at_tick(band[1])
                for p in endpoints), 'allocation corridor')
    # Split the requested dollar ceiling proportionally to the range's actual
    # token needs; this split is entirely independent of swap input/minOut.
    reference = decision._amounts(10**18, *band, x)
    dollars = sum(D(n)*p for n,p in zip(reference, prices))
    require(dollars > 0, 'empty allocation range')
    caps = tuple(min(a, int((target*D(n)/dollars).to_integral_value(rounding=ROUND_FLOOR)))
                 for a,n in zip(available, reference))
    ceiling = sum(D(n)*p for n,p in zip(caps, prices))
    require(0 < ceiling <= target, 'empty allocation budget')
    lo, hi = 0, 2**128-1
    while lo < hi:
        mid = (lo+hi+1)//2
        if all(all(n <= c for n,c in zip(decision._amounts(mid,*band,p),caps))
               for p in endpoints):
            lo = mid
        else:
            hi = mid-1
    require(lo > 0, 'allocation below raw precision')
    if swap is not None:
        # Do not advertise looser spare maxima that cannot improve the funded
        # corridor liquidity. Canonical tight caps also deduplicate equivalent
        # target alternatives before the bounded native portfolio vote.
        caps = tuple(max(decision._amounts(lo,*band,p)[i] for p in endpoints) for i in range(2))
        ceiling = sum(D(n)*p for n,p in zip(caps,prices))
    return {'caps': caps, 'min_liquidity': lo, 'principal_ceiling_usd': ceiling,
            'target_usd': target, 'execution_authorized': False,
            'inclusion_envelope': 'UNPROVEN'}
