"""Public controller-to-signer evidence, without keys or transport authority.

Full safe mandate and capital are independently recomputed, then refreshed to
its last checked pin. The controller adds independent fee/economics ceilings to
this evidence; signer.py/cjs repeat exact bounded-policy checks before secrets.
"""
from copy import deepcopy

import service_execution as se
import service_mandate as sm
import unsigned_mandate as um


def inspect_execution(*, candidate, approved, original, check, history, provider,
                      rpc, read, safe, latest, manager, operator, now, transaction,
                      fees, capital, value):
    import service_capital

    if type(capital) is not service_capital.Capital:
        raise ValueError('confirmed capital required')
    scoped = deepcopy(history)
    scoped['_service_option'] = (candidate['action'], candidate['expected_postconditions']['salt'])
    # The envelope is built from independent fee/nonce gates, not the transaction.
    envelope = {'type': 2, 'chainId': 8453, 'nonce': capital.db.execute(
        'SELECT count(*) FROM orders').fetchone()[0], 'gasLimit': fees.gas,
        'maxFeePerGas': fees.max_fee, 'maxPriorityFeePerGas': fees.priority,
        'to': manager, 'value': 0, 'accessList': []}
    gas = {'max_gas': fees.gas, 'max_fee': fees.max_fee,
           'max_priority': fees.priority, 'gas_budget_wei': fees.gas*fees.max_fee}
    result = um.inspect_candidate(deepcopy(candidate), check=check, rpc=rpc,
        read=read, head=safe, manager=manager, operator=operator, now=now,
        history=scoped, envelope=envelope, gas_policy=gas)
    fresh = result['mandate']
    # Re-evaluation may advance evidence timestamps, never the existing authority.
    # Compare every substantive field; retain the earlier of both expiries.
    if not (original['checked_at'] <= fresh['checked_at'] <= now
            and original['checked_at'] <= now < original['expires_at']):
        raise ValueError('safe mandate clock changed')
    effective_expiry = min(fresh['expires_at'], original['expires_at'])
    comparable = deepcopy(fresh)
    comparable['checked_at'] = original['checked_at']
    comparable['expires_at'] = original['expires_at']
    if not se._same(comparable, original):
        raise ValueError('full safe mandate changed')
    if not se._same(transaction, result['transaction']):
        raise ValueError('exact prepared transaction changed')
    refreshed = deepcopy(original)
    current = sm.recheck(rpc=rpc, read=read, manager=manager, operator=operator,
        head=latest, candidate=deepcopy(candidate), approved=refreshed,
        provider=provider, now=now)
    if not se._same(refreshed, approved):
        raise ValueError('last service validation changed')
    # Use freshly valued state for principal provenance; never simulated fees.
    capital.check(candidate, refreshed, current)
    if not approved['checked_at'] <= now < approved['expires_at']:
        raise ValueError('expired final mandate')
    inspection_mandate = dict(refreshed, expires_at=effective_expiry)
    final = um.inspect_mandate(deepcopy(candidate), mandate=inspection_mandate, rpc=rpc,
        read=read, head=latest, manager=manager, operator=operator, now=now,
        envelope=envelope, gas_policy=gas)
    if not se._same(transaction, final['transaction']):
        raise ValueError('final exact transaction changed')
    final['eth_price_usd'] = current['assets']['ETH']['price_usd']
    return final
