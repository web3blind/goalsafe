"""Single-leg same-pool/salt full-burn RECENTER, never a signer permit.

The isolated controller admits the fixed call only through independently
recomputed mandates, persistent Capital objects and the existing OPEN fee gates.
Its gas ceiling is a buffered current estimate, not a universal L1/FX theorem.
Signing requires the independently rebuilt exact bounded policy, never a flag.
"""
from decimal import Decimal as D

import decision
import inventory
import maintenance
import oracle_check as oc
import portfolio
import rebalance
import shadow
import valuation

MOVE = 'moveLiquidity(bytes32,uint128,(bytes32,bytes32,int24,int24,bool,uint256,uint160,uint256,uint256,uint256,uint128))'
SELECTOR = '0x' + oc.digest(MOVE.encode())[:8]
BLOCKER = 'CAPPED_RECENTER_INCLUSION_ENVELOPE_UNPROVEN'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def is_call(data):
    return isinstance(data, str) and data[:10].lower() == SELECTOR


def execution_fence(data):
    if is_call(data):
        raise ValueError(BLOCKER)


def prove_presign(candidate, inv, manager, operator, value, transaction, state, costs):
    """Offline component proof; signer fence stays unconditional.

    Returns numeric proofs and concrete unresolved premises, never a permit.
    """
    import presign_proof

    return presign_proof.prove(candidate, inv, manager, operator, value,
                               transaction, state, costs)


def pool_id(position):
    p = position
    return '0x' + oc.digest(bytes.fromhex(''.join(maintenance._word(n) for n in (
        int(p.currency0, 16), int(p.currency1, 16), p.fee,
        p.tick_spacing, int(p.hooks, 16)))))


def build(context, position, salt, params):
    plan = maintenance.Plan(context, position, salt, 'recenter', tuple(params))
    maintenance._validate(plan)
    require(len(plan.params) == 9, 'capped tuple required')
    return plan


def call(plan):
    maintenance._validate(plan)
    require(len(plan.params) == 9, "capped tuple required")
    lo, hi, direction, amount, limit, minimum, cap0, cap1, floor = plan.params
    return {'from': maintenance._hex(plan.context.caller, 20),
            'to': maintenance._hex(plan.context.manager, 20), 'value': '0x0',
            'gas': hex(5_000_000),
            'data': shadow.encode(MOVE, int(plan.salt, 16), plan.position.liquidity,
                int(pool_id(plan.position), 16), int(plan.salt, 16), lo, hi,
                int(direction), amount, limit, minimum, cap0, cap1, floor)}


def decode(candidate, inv, manager, operator):
    import servicing

    data = candidate['calldata']
    require(candidate['action'] == 'RECENTER' and is_call(data)
            and len(data) == 10 + 13 * 64, 'canonical capped recenter required')
    try:
        words = [int(data[i:i+64], 16) for i in range(10, len(data), 64)]
    except ValueError:
        raise ValueError('invalid capped calldata') from None
    rows = [r for r in inv['positions'] if int(r['salt'], 16) == words[0]]
    require(len(rows) == 1, 'unique source salt required')
    row = rows[0]
    require(words[1] == int(row['liquidity']) and words[2] == int(row['pool_id'], 16)
            and words[3] == words[0] and words[6] in (0, 1),
            'full removal and original pool/salt required')
    params = (inventory.narrow_signed(words[4], 24),
              inventory.narrow_signed(words[5], 24), bool(words[6]), *words[7:])
    plan = build(servicing._context(manager, operator, inv),
                 servicing._position(row), row['salt'], params)
    require(pool_id(plan.position) == row['pool_id'] and call(plan)['data'] == data
            and type(candidate['principal']) is int and candidate['principal'] == 0,
            'capped ABI mismatch')
    exp = candidate.get('expected_postconditions')
    if exp is not None:
        for k, n in zip(('tick_lower', 'tick_upper', 'swap_amount_in', 'min_amount_out',
                         'mint_cap0_raw', 'mint_cap1_raw', 'min_liquidity'),
                        (params[0], params[1], params[3], params[5], *params[6:])):
            require(type(exp.get(k)) is int and exp[k] == n, 'capped display/ABI mismatch')
    return plan


def budgets(value, row, quote, band, reserve):
    """Compatibility adapter to bounded portfolio sizing; reserve argument is retired."""
    old, = [p for p in value['positions'] if p['salt'] == row['salt']]
    result = rebalance.mint_budget(value, row, band, D(old['principal_usd']), swap=quote)
    return result['caps'], result['min_liquidity'], result['principal_ceiling_usd'], 0


def allocation_bounds(plan, value, target_usd=rebalance.PAIR_CAP):
    """Independent pinned bounds from decoded token maxima, not provider flags."""
    old, = [p for p in value['positions'] if p['salt'] == plan.salt]
    target = rebalance.decimal(target_usd)
    require(0 < target <= rebalance.PAIR_CAP, 'allocation target cap')
    caps = plan.params[6:8]
    require(len(caps) == 2 and all(type(n) is int and n >= 0 for n in caps), 'invalid mint caps')
    prices = [D(value['assets'][s]['price_usd']) / 10**valuation.DECIMALS[s] for s in old['symbols']]
    require(all(p.is_finite() and p > 0 for p in prices), 'invalid allocation prices')
    ceiling = sum(D(n)*p for n,p in zip(caps,prices))
    sibling = portfolio.lp(value)-D(old['principal_usd'])
    require(0 < ceiling <= target and sibling+ceiling <= rebalance.TOTAL_CAP, 'allocation cap ceiling')
    direction, amount, _, minimum = plan.params[2:6]
    source = 0 if direction else 1
    available = [int(value['assets'][s]['free_raw']) for s in old['symbols']]
    available[source] -= amount
    available[1-source] += minimum
    require(all(0 <= n <= a for n,a in zip(caps,available)), 'allocation funding without fees')
    endpoints = (int(old['sqrt_price_x96']), plan.params[4])
    require(all(all(n <= c for n,c in zip(decision._amounts(plan.params[-1],*plan.params[:2],x),caps))
                for x in endpoints), 'allocation endpoint liquidity')
    return ceiling


def check_caps(plan, old, new, value, sim):
    """Observed debit proof only; not an inclusion-envelope proof."""
    require(len(plan.params) == 9, 'missing token caps')
    allocation_bounds(plan, value)
    sqrt = int(sim['pool_poststate']['sqrt_price_x96'])
    minted = decision._amounts(int(new['liquidity']), *plan.params[:2], sqrt)
    caps = plan.params[6:8]
    require(all(0 <= n <= c for n,c in zip(minted, caps)), 'capped mint debit exceeded')
    expected_order = [r['salt'] for r in value['_prior_positions'] if r['salt'] != plan.salt] + [plan.salt]
    require(sim['open_salts'] == expected_order and
            new['opened_at'] == int(sim['simulated_timestamp'], 16),
            'capped salt order or child openedAt mismatch')
    return minted
