"""Connect a freshly recomputed service mandate to PUBLIC unsigned inspection.

No signing/verification admission is returned. RPC/check/read are caller-owned
trusted dependencies (synthetic in tests); this module never discovers accounts,
opens descriptors, loads wallet files, broadcasts, or upgrades execution flags.
"""
from copy import deepcopy
from decimal import ROUND_CEILING, Context, Decimal, localcontext

import capped_recenter as cr
import portfolio
import reconciliation as rec
import service_mandate as sm
import signer


def require(condition, message):
    if not condition:
        raise ValueError(message)


def ceil_e18(value):
    n = Decimal(value)
    require(n.is_finite() and n >= 0, 'invalid USD value')
    return str(int((n * 10**18).to_integral_value(rounding=ROUND_CEILING)))


def inspect_candidate(candidate, *, check, rpc, read, head, manager, operator,
                      now, history, envelope, gas_policy):
    """Recompute the real mandate, then inspect precisely its calldata.

    envelope is an independently approved EIP1559 envelope WITHOUT data;
    gas_policy is an independent caller ceiling. Never derive either from AI or
    an untrusted transaction. The returned transaction is unsigned public data.
    Caller must authenticate all injected sources; offline consistency is not
    authentication of a chain or an inclusion-time inventory envelope.
    """
    with localcontext(Context(prec=200)):
        require(set(envelope) == signer._FIELDS - {'data'}, 'exact envelope required')
        require(set(gas_policy) == {'max_gas','max_fee','max_priority','gas_budget_wei'},
                'exact gas ceiling required')
        require(all(type(n) is int and n > 0 for n in gas_policy.values()), 'invalid gas ceiling')
        mandate = check(candidate, manager=manager, operator=operator, now=now, history=history)
        native = ('execution_authorized' not in mandate and 'execution_blocker' not in mandate)
        blocked = (mandate.get('execution_authorized') is False
                   and mandate.get('execution_blocker') == cr.BLOCKER)
        require(mandate['complete'] is True and mandate.get('critical') is False
                and mandate.get('action') == 'RECENTER'
                and cr.is_call(candidate.get('calldata')) and (native or blocked),
                'unsigned blocked mandate required')
        require(mandate['manager'] == manager and mandate['operator'] == operator
                and mandate['chain_id'] == 8453 and mandate['calldata'] == candidate['calldata']
                and mandate['block_hash'] == head['hash'] and mandate['checked_at'] <= now < mandate['expires_at'],
                'mandate identity/freshness mismatch')
        return inspect_mandate(candidate, mandate=mandate, rpc=rpc, read=read,
            head=head, manager=manager, operator=operator, now=now,
            envelope=envelope, gas_policy=gas_policy)


def inspect_mandate(candidate, *, mandate, rpc, read, head, manager, operator,
                     now, envelope, gas_policy):
    """Inspect an already fully revalidated mandate on its last checked pin.

    This is consistency validation, not authentication or permission to sign.
    The controller must first independently recompute and compare the full mandate.
    """
    with localcontext(Context(prec=200)):
        require(set(envelope) == signer._FIELDS - {'data'}, 'exact envelope required')
        require(set(gas_policy) == {'max_gas','max_fee','max_priority','gas_budget_wei'}
                and all(type(n) is int and n > 0 for n in gas_policy.values()), 'invalid gas ceiling')
        pin = mandate.get('service_refresh', {}).get('block_hash', mandate['block_hash'])
        require(pin == head['hash'] and mandate['calldata'] == candidate['calldata']
                and mandate['manager'] == manager and mandate['operator'] == operator
                and mandate['chain_id'] == 8453 and mandate['complete'] is True
                and mandate['critical'] is False
                and mandate['checked_at'] <= now < mandate['expires_at'], 'last checked pin mismatch')
        inv, value = sm.snapshot(rpc, read, manager, operator, head)
        # The refreshed snapshot carries moving tick/range information. Only
        # stable identity and exact liquidity are authority-bound, as in recheck.
        rec._unchanged_positions(mandate['prior_positions'], inv['positions'])
        plan = sm.decode(candidate, inv, manager, operator)
        require(len(plan.params) == 9 and list(plan.params) == mandate['expected_service']['swap_params'],
                'mandate parameters changed')
        cr.allocation_bounds(plan, value, candidate['allocation']['target_usd'])
        row, = [r for r in inv['positions'] if r['salt'] == plan.salt]
        priced, = [r for r in value['positions'] if r['salt'] == plan.salt]
        implementation = plan.context.implementation.lower()
        code = rpc('eth_getCode', [manager, {'blockHash':head['hash'],'requireCanonical':True}])
        words = ['0x'+candidate['calldata'][i:i+64] for i in range(10,len(candidate['calldata']),64)]
        intent = dict(manager=manager, operator=operator, implementation=implementation,
                      block_number=str(int(head['number'],16)), block_hash=head['hash'],
                      block_timestamp=str(int(head['timestamp'],16)), expires_at=str(mandate['expires_at']),
                      calldata_hash='0x'+cr.oc.digest(bytes.fromhex(candidate['calldata'][2:])), words=words,
                      currency0=row['currency0'], currency1=row['currency1'], fee=str(row['fee']),
                      tick_spacing=str(plan.position.tick_spacing), hooks=plan.position.hooks,
                      sibling_usd_e18=ceil_e18(portfolio.lp(value)-Decimal(priced['principal_usd'])),
                      **{k:str(v) for k,v in gas_policy.items()})
        for i,symbol in enumerate(priced['symbols']):
            price = Decimal(value['assets'][symbol]['price_usd'])
            encoded_price = ceil_e18(price)
            require(price*10**18 == Decimal(encoded_price), 'nonexact authorization price')
            intent['price'+str(i)+'_e18'] = encoded_price
            intent['spendable'+str(i)] = str(int(value['assets'][symbol]['free_raw'])+int(priced['principal_raw'][i]))
        snapshot = {'chain_id':'8453','manager':manager,'operator':operator,'implementation':implementation,
                    'manager_code':code,'block_number':intent['block_number'],'block_hash':head['hash'],
                    'block_timestamp':intent['block_timestamp'],'now':str(now),'source_salt':row['salt'],
                    'source_liquidity':row['liquidity'],'pool_id':row['pool_id']}
        tx = dict(deepcopy(envelope),data=mandate['calldata'])
        inspected = signer.validate_controller_move(tx,approved_transaction=deepcopy(tx),expected_sender=operator,
                                                manager=manager,intent=intent,snapshot=snapshot)
        require(inspected.get('execution_authorized') is False
                and inspected.get('inclusion') == 'UNPROVEN', 'inspection cannot authorize execution')
        return {'inspection':inspected,'mandate':mandate,'transaction':tx,
                'intent':intent,'snapshot':snapshot}
