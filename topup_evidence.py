"""Pinned TOPUP provider evidence; shares the production provider's read/cache fences."""
from copy import deepcopy
from decimal import Decimal as D

import entry
import recenter_swap
import topup
import topup_settlement
import valuation


def collect(provider, manager, operator, head, now, calldata, inv, value, read):
    plan=topup.decode({'action':'TOPUP','calldata':calldata,'principal':0},inv,manager,operator)
    topup.oracle_gate(read,manager,head,plan.row)
    # Reuse independently checked clone/helper/balance/claim evidence. Claim is
    # an observation only: the signed transaction is exclusively this allocate.
    e=provider._collect_bound(manager,operator,head,now,None,plan.salt,(inv,value),read)
    sim,_=provider._simulate(head,calldata,plan.row,inv['positions'])
    quote,gas=provider._fees({'from':operator,'to':manager,'data':calldata},head,
                            D(value['assets']['ETH']['price_usd']))
    before={valuation.TOKENS[s]:int(a['free_raw']) for s,a in value['assets'].items()}
    outcome=topup_settlement.accounting(plan,sim['positions'],before,sim['balances'],sim['logs'],
        manager,operator,protocol_fee=sim['pool_poststate']['protocol_fee'])
    symbols=next(r['symbols'] for r in value['positions'] if r['salt']==plan.salt)
    source=0 if plan.words[4] else 1
    loss=max(D(0),D(plan.words[5])*D(value['assets']['USDC']['price_usd'])/10**6
        -D(outcome['swap_output_raw'])*D(value['assets'][symbols[1-source]]['price_usd'])
        /10**valuation.DECIMALS[symbols[1-source]])
    total=recenter_swap.cost_bound(plan.words[5],plan.words[7],
        (plan.row['currency0'],plan.row['currency1']),value,gas,loss)
    reference=dict(plan.row,liquidity=str(plan.words[-1]))
    models,forecast=provider._economics(read,manager,head,reference,value,total,plan.words[2:4])
    e.update(simulation=sim,gas_cost_upper_usd=gas,total_cost_upper_usd=total,
        forecast_evidence=forecast,retained_fees_raw=outcome['retained_fees_raw'],
        fee_quote=quote,complete=True,reason_codes=[])
    e['pools']=list(models)
    for sibling in inv['positions']:
        if sibling['salt']!=plan.salt:
            sibling_models,_=provider._economics(read,manager,head,sibling,value,total)
            e['pools'].extend(sibling_models)
    provider._canonical(head)
    if not 0<=provider.clock()-now<=60:
        raise ValueError('SERVICE_EVIDENCE_STALE')
    return deepcopy(e)
