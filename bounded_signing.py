"""Exact bounded-move policy, not a boolean permission or an inclusion oracle.

Caller authenticates chain/economics/capital; Python and Node independently check
this public evidence before keys and against the actual signed bytes. Atomic
mint maxima bound token debits, not future market valuations or Base L1/FX fees.
"""
from copy import deepcopy
from decimal import Decimal, ROUND_FLOOR, localcontext

import unsigned_checks as uc

VERSION = 'goalsafe_bounded_move_v1'


def costs(*, fees, quote, mandate, capital, eth_price_usd):
    with localcontext() as ctx:
        ctx.prec = 200
        spent = capital.db.execute('SELECT coalesce(sum(paid),0) FROM orders').fetchone()[0]
        return {
            'network_budget_wei': str(fees.wei),
            'l1_upper_wei': str(quote['l1_fee_upper_bound_wei']),
            'operator_upper_wei': str(quote['budget_operator_fee_wei']),
            'eth_usd_e8': str(max(fees.price_e8, int((Decimal(eth_price_usd)*102000000).to_integral_value(rounding='ROUND_CEILING')))),
            'remaining_budget_wei': str(10**15 - spent),
            'all_in_limit_e18': str(int((Decimal(mandate['total_cost_upper_usd'])*10**18).to_integral_value(rounding=ROUND_FLOOR))),
            'observed_loss_e18': str(int((Decimal(mandate['expected_service']['loss_usd'])*10**18).to_integral_value(rounding='ROUND_CEILING'))),
        }


def prepare(result, *, fees, quote, mandate, capital):
    return {'version': VERSION, 'intent': deepcopy(result['intent']),
            'snapshot': deepcopy(result['snapshot']),
            'costs': costs(fees=fees, quote=quote, mandate=mandate, capital=capital,
                           eth_price_usd=result['eth_price_usd'])}


def validate(transaction, approved, manager, operator, certificate):
    uc.require(type(certificate) is dict and set(certificate) == {'version','intent','snapshot','costs'})
    uc.require(certificate['version'] == VERSION)
    i, s, c = (certificate[k] for k in ('intent','snapshot','costs'))
    uc.require(type(i) is dict and type(s) is dict)
    uc.validate(transaction, approved, i, s, manager, operator)
    uc.min_out(i)
    uc.require(type(c) is dict and set(c) == {'network_budget_wei','l1_upper_wei',
        'operator_upper_wei','eth_usd_e8','remaining_budget_wei','all_in_limit_e18','observed_loss_e18'})
    n = {k: uc.quantity(v) for k,v in c.items()}
    w = [int(x,16) for x in i['words']]
    # The authenticated runtime implements only USDC-input, same-pool replacement.
    source = 0 if w[6] else 1
    uc.require(i['currency'+str(source)] == '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913')
    uc.require(0 < uc.quantity(i['expires_at'],64)-uc.quantity(s['now'],64) <= 60)
    uc.require(n['l1_upper_wei'] > 0 and n['eth_usd_e8'] > 0)
    network = n['network_budget_wei']
    uc.require(transaction['gasLimit']*transaction['maxFeePerGas'] + 2*(n['l1_upper_wei']+n['operator_upper_wei']) <= network)
    uc.require(0 < network <= n['remaining_budget_wei'] <= 10**15)
    uc.require(network*n['eth_usd_e8'] <= 10**24)
    decimals = (18,6) if int(i['currency0'],16) == 0 else (6,8)
    prices = [uc.quantity(i['price'+str(k)+'_e18']) for k in (0,1)]
    ceil = lambda a,b: (a+b-1)//b
    output = 1-source
    dust = sum(ceil(p,10**d) for p,d in zip(prices,decimals))
    worst = max(0,ceil(w[7]*prices[source],10**decimals[source])
                - w[9]*prices[output]//10**decimals[output] + dust)
    loss = max(worst,n['observed_loss_e18'])
    uc.require(ceil(network*n['eth_usd_e8'],10**8)+loss <= n['all_in_limit_e18'])
    return {'calldata_hash':i['calldata_hash'], 'expires_at':i['expires_at'],
            'block_hash':s['block_hash'], 'validation':VERSION}
