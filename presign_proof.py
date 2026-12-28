"""Offline bounded portfolio necessary-condition proof, NOT a signing permit.

A successful theorem is conditional on independently authenticated input state.
No observed/simulated balances are upper bounds on future prices, fees or gifts.
All money arithmetic is rational; token maxima bind the exact canonical call.
No RPC, signer, DB, transport, configuration or persistent ledger is imported.
"""
from dataclasses import dataclass
from fractions import Fraction as F
import hashlib

import capped_recenter as capped
import valuation


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(n, *, nonnegative=True):
    require(type(n) in (str, int, F), 'exact rational required')
    try:
        value = F(n)
    except (ValueError, ZeroDivisionError):
        raise ValueError('finite exact rational required') from None
    require(not nonnegative or value >= 0, 'negative quantity')
    return value


def raw(n):
    require(type(n) is int and 0 <= n < 2**256, 'raw uint256 required')
    return n


@dataclass(frozen=True)
class State:
    # Monetary values at a fixed authorization valuation, NOT inclusion marks.
    price_per_raw: tuple
    unprotected_idle: tuple
    sibling_committed_usd: F
    # Includes incumbent LP AND controlled volatile idle, excludes gifts/fees.
    pair_controlled_usd: F
    total_controlled_usd: F


@dataclass(frozen=True)
class CostBudget:
    spent_wei: int
    operator_balance_wei: int
    # Existing policy must be passed explicitly; this module invents no limits.
    total_budget_wei: int
    operation_limit_usd: F
    total_operation_limit_usd: F
    eth_usd: F


@dataclass(frozen=True)
class LocalProof:
    transaction_sha256: str
    mint_upper_usd: F
    mint_upper_raw: tuple
    swap_input_notional_usd: F
    gross_debit_upper_raw: tuple
    guaranteed_output_raw: int
    min_out_loss_upper_usd: F
    l2_fee_upper_wei: int
    mint_and_funding_proven: bool
    # Conditional theorem is deliberately not financial authorization.
    presign_admitted: bool
    execution_authorized: bool
    missing_conditions: tuple


def _transaction(tx, plan):
    required = {'type', 'chainId', 'nonce', 'to', 'value', 'data', 'gas',
                'maxFeePerGas', 'maxPriorityFeePerGas', 'accessList'}
    require(type(tx) is dict and set(tx) == required, 'exact unsigned type-2 fields required')
    require(tx['type'] == 2 and type(tx['type']) is int
            and tx['chainId'] == 8453 and type(tx['chainId']) is int,
            'Base type-2 required')
    for key in ('nonce', 'value', 'gas', 'maxFeePerGas', 'maxPriorityFeePerGas'):
        raw(tx[key])
    require(tx['value'] == 0 and tx['gas'] > 0
            and tx['maxPriorityFeePerGas'] <= tx['maxFeePerGas']
            and tx['accessList'] == [], 'unsupported transaction envelope')
    expected = capped.call(plan)
    require(tx['to'] == expected['to'] and tx['data'] == expected['data'],
            'fixed bytes or manager mismatch')
    # Canonical ABI identity is also checked by capped.decode at the public API.
    import json
    return hashlib.sha256(json.dumps(tx, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def prove(candidate, inv, manager, operator, value, tx, state, costs):
    """Prove controlled mint/debit bounds for EVERY successful fixed-call outcome.

    This is a useful sufficient subset: fund gross debit entirely from known
    unprotected idle, plus minOut on the output side. No burn/fee/gift credit is
    needed, so protected idle plus all new net fees survive. Restrictive funding
    is reported as such, never as an on-chain impossibility.

    Capital changes outside mint (incumbent revaluation, burn conversion, swap
    surplus and unrelated receipts) must not be silently called fresh investment.
    Their attribution is NOT encoded in moveLiquidity; full shared-capital proof
    therefore remains conditional on an authenticated controlled-capital ledger.
    """
    require(type(state) is State and type(costs) is CostBudget, 'typed complete evidence required')
    plan = capped.decode(candidate, inv, manager, operator)
    digest = _transaction(tx, plan)
    require(len(state.price_per_raw) == len(state.unprotected_idle) == 2, 'both token states required')
    prices = tuple(number(p) for p in state.price_per_raw)
    require(min(prices) > 0, 'both usable prices required')
    idle = tuple(raw(n) for n in state.unprotected_idle)
    old, = [r for r in value['positions'] if r['salt'] == plan.salt]
    require(tuple(old['symbols']) in (('ETH', 'USDC'), ('USDC', 'cbBTC')), 'unsupported pair')
    for s, p, n in zip(old['symbols'], prices, idle):
        require(p == number(str(value['assets'][s]['price_usd'])) / 10**valuation.DECIMALS[s],
                'authorization price substitution')
        require(n <= int(value['assets'][s]['free_raw']), 'unprotected funds exceed known idle')
    sibling = number(state.sibling_committed_usd)
    pair = number(state.pair_controlled_usd)
    total = number(state.total_controlled_usd)
    require(total >= pair + sibling, 'incomplete controlled-capital accounting')
    lo, hi, direction, amount, limit, minimum, cap0, cap1, floor = plan.params
    caps = (raw(cap0), raw(cap1))
    require(floor > 0 and amount > 0 and minimum > 0, 'positive swap and liquidity required')
    source = 0 if direction else 1
    output = 1-source
    mint = sum((n*p for n, p in zip(caps, prices)), F(0))
    require(0 < mint <= 40 and sibling + mint <= 50, 'fixed mint capital ceiling')
    gross = list(caps)
    gross[source] += amount
    # For any outcome q >= minimum, caps[out] <= idle[out]+q.
    require(gross[source] <= idle[source]
            and caps[output] <= idle[output]+minimum, 'unprotected funding insufficient')
    swap_notional = amount*prices[source]
    loss = max(F(0), swap_notional-minimum*prices[output])
    # Same frozen-price minimum-out guard; NOT an inclusion-time oracle proof.
    require(minimum*prices[output] >= swap_notional*F(999, 1000), 'fixed minOut protection')
    spent, balance, budget = (raw(n) for n in
                             (costs.spent_wei, costs.operator_balance_wei, costs.total_budget_wei))
    eth = number(costs.eth_usd)
    require(eth > 0, 'ETH/USD required even with zero manager ETH')
    gas_upper = tx['gas']*tx['maxFeePerGas']
    require(spent <= budget and gas_upper <= min(balance, budget-spent), 'L2 nonreplenishing budget')
    gas_usd = F(gas_upper, 10**18)*eth
    require(gas_usd <= number(costs.operation_limit_usd), 'L2 USD budget')
    require(gas_usd+loss <= number(costs.total_operation_limit_usd), 'gas plus worst minOut loss budget')
    # Not opaque proof flags: these are concrete missing universal premises.
    missing = (
        'AUTHENTICATED_CONTROLLED_CAPITAL_ATTRIBUTION_AND_SERIAL_RESERVATION',
        'INCLUSION_PRICE_AND_ORACLE_VALIDITY_FOR_FIXED_MINOUT',
        'BASE_L1_OPERATOR_FEES_AND_ETH_USD_UNIVERSAL_UPPER_BOUND',
        'CANONICAL_IMPLEMENTATION_RIGHTS_FRESHNESS_AND_REMAINING_POLICY_GATES',
    )
    return LocalProof(digest, mint, caps, swap_notional, tuple(gross), minimum,
                      loss, gas_upper, True, False, False, missing)


def hookless_mint(sqrt_price, sqrt_lower, sqrt_upper, caps):
    """Integer translation of pinned LiquidityAmounts + core ceil debit math.

    This is mathematics, not execution of downloaded Solidity. For token0,
    I=floor(a*b/Q), L<=floor(cap*I/(b-a)) implies
    L*Q*(b-a)/(a*b)<=cap, so rounding the debit UP still fits integer cap.
    Token1 follows from L<=floor(cap*Q/(b-a)). min selects both inside.
    """
    q = 2**96
    require(all(type(n) is int and 0 < n < 2**160
                for n in (sqrt_price, sqrt_lower, sqrt_upper)), 'sqrt uint160 required')
    require(sqrt_lower < sqrt_upper and len(caps) == 2, 'ordered range required')
    cap0, cap1 = (raw(n) for n in caps)
    a, b = sqrt_lower, sqrt_upper

    def liquidity0(x, y):
        return cap0*((x*y)//q)//(y-x)

    def liquidity1(x, y):
        return cap1*q//(y-x)

    def ceildiv(n, d):
        return (n+d-1)//d

    if sqrt_price <= a:
        liquidity = liquidity0(a, b)
        debit = (ceildiv(liquidity*q*(b-a), a*b), 0)
    elif sqrt_price >= b:
        liquidity = liquidity1(a, b)
        debit = (0, ceildiv(liquidity*(b-a), q))
    else:
        liquidity = min(liquidity0(sqrt_price, b), liquidity1(a, sqrt_price))
        debit = (ceildiv(liquidity*q*(b-sqrt_price), sqrt_price*b),
                 ceildiv(liquidity*(sqrt_price-a), q))
    require(0 < liquidity < 2**128, 'reverting liquidity outcome')
    require(all(n <= c for n, c in zip(debit, caps)), 'integer mint theorem violated')
    return liquidity, debit


def validate_outcome(proof, *, mint_raw, swap_out_raw, retained_fees_raw,
                     unsolicited_raw, external_revaluation_usd):
    """Synthetic theorem exerciser, not post-receipt admission or a send path.

    Arbitrary positive fees, gifts and market marks do not alter fixed debit caps.
    The quantities are separated, never credited to a new investment allowance.
    """
    require(type(proof) is LocalProof and proof.mint_and_funding_proven, 'local proof required')
    require(len(mint_raw) == len(retained_fees_raw) == len(unsolicited_raw) == 2,
            'two-token outcome required')
    for n, bound in zip(mint_raw, proof.mint_upper_raw):
        require(raw(n) <= bound, 'debit exceeds theorem envelope')
    require(raw(swap_out_raw) >= proof.guaranteed_output_raw, 'unsuccessful minOut outcome')
    for n in (*retained_fees_raw, *unsolicited_raw):
        raw(n)
    number(external_revaluation_usd, nonnegative=False)
    return {'controlled_debit_bounded': True, 'fees_are_new_allowance': False,
            'gifts_are_new_allowance': False, 'marks_are_new_allowance': False,
            'execution_authorized': False}
