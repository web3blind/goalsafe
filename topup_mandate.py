"""Independent TOPUP admission and fixed-call refresh. No model authority."""
from copy import deepcopy
from decimal import Decimal as D
from fractions import Fraction

import decision
import inventory
import portfolio
import recenter_swap
import reconciliation as rec
import service_mandate as sm
import servicing
import topup
import topup_settlement
import valuation


def require(ok, message):
    if not ok:
        raise ValueError(message)


def outcome(candidate,plan,value,e,manager,operator,head,read):
    sim=e['simulation']
    for key,wanted in dict(source='pinned_stateful_simulation',success=True,manager=manager,
                            operator=operator,block_hash=head['hash'],calldata=candidate['calldata']).items():
        require(type(sim.get(key)) is type(wanted) and sim[key]==wanted,'topup independent simulation identity')
    require(rec.quantity(sim['simulated_block'])==rec.quantity(head['number'])+1
        and rec.quantity(sim['simulated_timestamp'])==rec.quantity(head['timestamp'])+1,
        'topup simulation child pin')
    before={valuation.TOKENS[s]:int(a['free_raw']) for s,a in value['assets'].items()}
    state=sim['pool_poststate']
    require(state['initialized'] is True and int(state['active_liquidity'])>0
        and state['lp_fee']==plan.row['fee'], 'topup pool poststate')
    result=topup_settlement.accounting(plan,sim['positions'],before,sim['balances'],sim['logs'],
        manager,operator,protocol_fee=state['protocol_fee'])
    require(int(state['sqrt_price_x96'])==result['mint_sqrt_price_x96']
        and state['tick']==result['mint_tick'] and sim['open_salts']==[r['salt'] for r in plan.prior],
        'topup operation poststate mismatch')
    fresh_limit=recenter_swap.refresh_quote(read,manager,head,plan.row,plan)
    x=result['mint_sqrt_price_x96']
    require((x>=fresh_limit if plan.words[4] else x<=fresh_limit), 'topup refreshed price limit')
    increment,old,sibling=topup.exposure(plan,value)
    prices={s:D(a['price_usd']) for s,a in value['assets'].items()}
    pool=next(p for p in e['pools'] if p.pool_id==plan.row['pool_id'])
    decision._validate(e['policy'],e['pools'],rec.quantity(head['timestamp']),())
    require(decision._pool_eligible(pool,value,e['policy'],prices),'topup refreshed pool veto')
    symbols=next(r['symbols'] for r in value['positions'] if r['salt']==plan.salt)
    source=0 if plan.words[4] else 1
    minimum=Fraction(plan.words[7])*Fraction(prices[symbols[1-source]])/10**valuation.DECIMALS[symbols[1-source]]
    require(minimum>=Fraction(plan.words[5])*Fraction(prices['USDC'])/10**6*Fraction(999,1000),
            'topup fixed minOut protection')
    spot=(D(x)/valuation.Q96)**2*D(10)**(valuation.DECIMALS[symbols[0]]-valuation.DECIMALS[symbols[1]])
    require(plan.words[2]<state['tick']<plan.words[3]
        and abs(spot/(prices[symbols[0]]/prices[symbols[1]])-1)<=e['policy'].max_spot_deviation,
        'topup post-swap price veto')
    economics=topup.incremental_economics(plan,value,rate=e['forecast_evidence']['fee_yield_per_day'],
        forecast=e['forecast_evidence'],gas_usd=e['gas_cost_upper_usd'],policy=e['policy'])
    require(D(economics['cost_upper_usd'])<=D(e['total_cost_upper_usd'])
        and D(e['total_cost_upper_usd'])<=D(candidate['economics']['cost_upper_usd']), 'topup all-in cost worsened')
    target=next(p for p in result['positions'] if p['salt']==plan.salt)
    actual_raw=valuation.principal_amounts(int(target['liquidity']),*plan.words[2:4],x)
    actual_usd=sum(D(n)*prices[s]/10**valuation.DECIMALS[s] for n,s in zip(actual_raw,symbols))
    require(e['policy'].min_position_usd<=actual_usd<=e['policy'].max_position_usd and actual_usd+sibling<=e['policy'].max_total_lp_usd
        and actual_usd<=pool.depth_usd*e['policy'].max_depth_fraction,'topup actual exposure/depth exceeded')
    post=deepcopy(value);post['_prior_positions']=deepcopy(result['positions'])
    next(r for r in post['positions'] if r['salt']==plan.salt)['sqrt_price_x96']=str(x)
    for s,a in post['assets'].items():a['free_raw']=str(result['balances'][valuation.TOKENS[s]])
    portfolio.service_budget(value,post,pair_before=Fraction(old),pair_after=Fraction(actual_usd))
    from mandate import _reserve
    move=max(D('1.0001')**(max(p.observed_ticks)-min(p.observed_ticks))-1 for p in e['pools'])
    require(D(result['balances'][rec.USDC])/10**6>=_reserve(value,move),'topup dynamic reserve')
    return dict(result,topup_words=list(plan.words),swap_protocol_fee=state['protocol_fee'],
        loss_usd=str(max(D(0),D(plan.words[5])*prices['USDC']/10**6
            -D(result['swap_output_raw'])*prices[symbols[1-source]]/10**valuation.DECIMALS[symbols[1-source]])),
        incremental_economics=economics)


def check(candidate,*,manager,operator,now,history,rpc,read,head,inv,value,plan,risk_provider,evidence_provider,risk_cache):
    from mandate import _risk

    topup.oracle_gate(read,manager,head,plan.row)
    topup.capital_bound(plan,history.get('_topup_controlled_usdc_raw'))
    checked,expires=_risk(risk_provider,manager=manager,operator=operator,head=head,
        symbols=('ETH','USDC','cbBTC') if any(r['currency1']==valuation.TOKENS['cbBTC'] for r in inv['positions'])
        or int(value['assets']['cbBTC']['free_raw']) else ('ETH','USDC'),now=now,cache=risk_cache)
    e=sm.evidence(evidence_provider,manager,operator,head,now,candidate['calldata'])
    h=deepcopy(history)
    h.update(inventory=inv,valuation=value,pools=e['pools'],policy=e['policy'],risk_stop=e['risk_stop'])
    h['_service_option']=('TOPUP',plan.salt)
    regenerated=topup.prepare(manager,operator,now=now,history=h,salt=plan.salt,amount=plan.words[5],
        read=read,head=head,gas_cost_usd=e['gas_cost_upper_usd'],min_amount_out=plan.words[7])
    require(regenerated['calldata']==candidate['calldata'] and regenerated['allocation']==candidate['allocation']
        and regenerated['expected_postconditions']==candidate['expected_postconditions'], 'topup independent parameters veto')
    for key in ('incremental_principal_floor_usd','incremental_forecast_usd','incumbent_carry_counted_usd'):
        require(regenerated['economics'][key]==candidate['economics'][key], 'topup displayed incremental economics changed')
    expected=outcome(candidate,plan,value,e,manager,operator,head,read)
    checked_at=max(checked,e['checked_at']);expiry=min(expires,e['expires_at'])
    def ceiling(number):return str(int((D(number)*10**18).to_integral_value(rounding='ROUND_CEILING')))
    old_value=next(r for r in value['positions'] if r['salt']==plan.salt)
    signing_base={'manager':manager,'operator':operator,'implementation':inventory.IMPLEMENTATION,
        'manager_code':inventory.CLONE_CODE,'block_number':str(candidate['block']),'block_hash':head['hash'],
        'block_timestamp':str(rec.quantity(head['timestamp'])),'now':str(checked_at),'expires_at':str(expiry),
        'pool':{k:plan.row[k] if k in ('currency0','currency1','hooks') else str(plan.row[k])
                for k in ('currency0','currency1','fee','tick_spacing','hooks')},
        'position':{k:plan.row[k] if k in ('salt','pool_id','tick_lower','tick_upper') else str(plan.row[k])
                    for k in ('salt','pool_id','tick_lower','tick_upper','liquidity','opened_at')},
        'price0_e18':ceiling(value['assets'][old_value['symbols'][0]]['price_usd']),
        'price1_e18':ceiling(value['assets'][old_value['symbols'][1]]['price_usd']),
        'confirmed_usdc_raw':str(history['_topup_controlled_usdc_raw']),
        'free_usdc_raw':str(value['assets']['USDC']['free_raw']),
        'old_usd_e18':ceiling(old_value['principal_usd']),
        'sibling_usd_e18':ceiling(portfolio.lp(value)-D(old_value['principal_usd'])),
        'calldata':candidate['calldata']}
    return {'chain_id':8453,'manager':manager,'operator':operator,'action':'TOPUP','calldata':candidate['calldata'],
        'block_hash':head['hash'],'checked_at':max(checked,e['checked_at']),'expires_at':min(expires,e['expires_at']),
        'complete':True,'critical':False,'prior_positions':deepcopy(inv['positions']),
        'approved_leg':plan.leg,'allocation':deepcopy(candidate['allocation']),
        'allocation_display':deepcopy(candidate['expected_postconditions']),
        'topup_economics':deepcopy(candidate['economics']),'expected_service':expected,
        'topup_signing_base':signing_base,
        'topup_bounds':{'confirmed_usdc_raw':history['_topup_controlled_usdc_raw'],
            'gross_usdc_cap_raw':plan.gross_usdc,'mint_caps_raw':list(plan.words[8:10]),
            'increment_liquidity_min':plan.words[-1],'old_liquidity':int(plan.row['liquidity']),
            'balances_before':deepcopy(expected['balances_before'])},
        'total_cost_upper_usd':candidate['economics']['cost_upper_usd'],
        'risk_base_usd':str(portfolio.risk_base(value))}


def recheck(*,rpc,read,manager,operator,head,candidate,approved,provider,now):
    require(candidate['calldata']==approved['calldata'] and approved['checked_at']<=now<=approved['expires_at']
        and candidate['allocation']==approved['allocation']
        and candidate['expected_postconditions']==approved['allocation_display']
        and candidate['economics']==approved['topup_economics'],'topup refresh authority changed')
    inv,value=sm.snapshot(rpc,read,manager,operator,head)
    rec._unchanged_positions(approved['prior_positions'],inv['positions'])
    plan=topup.decode(candidate,inv,manager,operator)
    require(plan.leg==approved['approved_leg'] and list(plan.words)==approved['expected_service']['topup_words'],
            'topup signed parameters changed')
    topup.oracle_gate(read,manager,head,plan.row)
    topup.capital_bound(plan,approved['topup_bounds']['confirmed_usdc_raw'])
    e=sm.evidence(provider,manager,operator,head,now,candidate['calldata'])
    require(D(e['total_cost_upper_usd'])<=D(approved['total_cost_upper_usd']),'topup refresh cost exceeded')
    current=outcome(candidate,plan,value,e,manager,operator,head,read)
    require(current['balances_before']==approved['topup_bounds']['balances_before'],'topup initial balances changed')
    # Absolute signed caps/floor are unchanged. Current output/fees/liquidity may
    # vary within them; the canonical receipt is reconstructed independently.
    approved['expected_service']=current
    approved['service_refresh']={'block_hash':head['hash'],'block':head['number'],'checked_at':now}
    return value
