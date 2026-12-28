"""Canonical actual capped outcome, never the last simulation's prediction.

Token Transfer nets and v4 events bind the actual mint, swap and residuals.
Native has no Transfer logs: require the pinned manager's receive() and outer
fixEtherBalance transaction-local events, bound exactly to canonical endpoints.
"""
import capped_recenter as cr
import decision
import inventory
import oracle_check as oc
import recenter_swap
import reconciliation as rec
import valuation


def require(ok, reason):
    if not ok:
        raise ValueError('capped outcome: '+reason)


def rows(positions):
    return [{k:p[k] for k in (*rec.POSITION_FIELDS,'liquidity')} for p in positions]


def balance(rpc, manager, token, block):
    return (rec.quantity(rpc('eth_getBalance',[manager,block])) if token==oc.ZERO
        else rec.view(rpc,token,'balanceOf(address)',block,(int(manager,16),)))


def native_witness(receipt, manager, operator, before, after):
    """Pinned BaseLPManager receive/fixEtherBalance, not an end-block guess."""
    received='0x'+oc.digest(b'EtherReceived(uint256,uint256,address)')
    changed='0x'+oc.digest(b'EtherBalanceChanged(uint256,uint256,uint256,address)')
    selected={received:[],changed:[]}
    for log in receipt['logs']:
        if log['address']==manager and log['topics'][0] in selected:
            selected[log['topics'][0]].append(log)
    delta=after-before
    require(delta>=0, 'native debit prohibited')
    if delta==0:
        require(not selected[received] and not selected[changed], 'unexpected native movement')
        return
    require(len(selected[received])==len(selected[changed])==1, 'native local events required')
    incoming,closing=selected[received][0],selected[changed][0]
    require(incoming['topics']==[received,'0x'+format(after,'064x'),'0x'+format(delta,'064x'),
                '0x'+format(int(inventory.POOL_MANAGER,16),'064x')]
            and incoming['data']=='0x', 'native sender/amount/balance mismatch')
    require(closing['topics']==[changed,'0x'+format(before,'064x'),'0x'+format(after,'064x'),'0x'+64*'0']
            and oc.words(closing['data'],1)==[int(operator,16)]
            and rec.quantity(incoming['logIndex'])<rec.quantity(closing['logIndex']),
            'native operation boundary mismatch')


def reconstruct(approved, receipt, manager, head, parent, rpc, snapshot):
    import service_reconciliation

    require(approved['action']=='RECENTER' and cr.is_call(approved['calldata']), 'bounded selector required')
    require(receipt['blockHash']==head['hash'] and receipt['blockNumber']==head['number']
        and head['parentHash']==parent['hash'], 'canonical outcome pins')
    prior=approved['prior_positions'];forecast=approved['expected_service']
    plan=cr.decode({'action':'RECENTER','calldata':approved['calldata'],'principal':0},
        {'positions':prior,'block':rec.quantity(parent['number']),'block_hash':parent['hash']},
        manager,approved['operator'])
    require(list(plan.params)==forecast['swap_params'], 'signed parameters changed')
    refresh=approved.get('service_refresh')
    if refresh:
        anchor=rpc('eth_getBlockByNumber',[refresh['block'],False])
        require(anchor['hash']==refresh['block_hash'] and anchor['number']==refresh['block']
            and rec.quantity(anchor['number'])<=rec.quantity(parent['number']), 'refresh anchor changed')
    def pinned(method,args):
        return parent if method=='eth_getBlockByNumber' and args==['safe',False] else rpc(method,args)
    rec._unchanged_positions(prior,inventory.collect(manager,rpc=pinned)['positions'])
    actual=rows(snapshot['positions']);salt=plan.salt
    rec.positions_match(actual,actual)
    old=next(p for p in prior if p['salt']==salt)
    target=[p for p in actual if p['salt']==salt]
    require(len(target)==1 and len(actual)==len(prior), 'complete actual portfolio required')
    new=target[0]
    require(all(new[k]==old[k] for k in rec.POSITION_FIELDS
        if k not in ('tick_lower','tick_upper','opened_at'))
        and (new['tick_lower'],new['tick_upper'])==plan.params[:2]
        and new['opened_at']==rec.quantity(head['timestamp'])
        and plan.params[-1]<=int(new['liquidity'])<2**128, 'actual position outside signed geometry')
    require([p['salt'] for p in actual]==[p['salt'] for p in prior if p['salt']!=salt]+[salt],
        'actual salt order')
    rec._unchanged_positions([p for p in prior if p['salt']!=salt],
                            [p for p in actual if p['salt']!=salt])
    params=list(plan.params);protocol=forecast.get('swap_protocol_fee',0)
    output,sqrt,_=recenter_swap.swap_event(receipt['logs'],manager,old,params,protocol_fee=protocol)
    minted=decision._amounts(int(new['liquidity']),*params[:2],sqrt)
    require(all(0<=n<=cap for n,cap in zip(minted,params[6:8])), 'actual mint exceeds signed cap')
    pair=(old['currency0'],old['currency1']);source=0 if params[2] else 1
    require(pair[source]==rec.USDC, 'unsupported input currency')
    before={};after={};deltas={}
    require(set(forecast['balances_before'])==set(valuation.TOKENS.values()), 'complete starting balances')
    for token in forecast['balances_before']:
        before[token]=balance(rpc,manager,token,parent['number'])
        require(before[token]==int(forecast['balances_before'][token]), 'predecessor balance changed')
        after[token]=balance(rpc,manager,token,head['number'])
        deltas[token]=after[token]-before[token]
        if token not in pair:require(deltas[token]==0, 'unrelated asset changed')
        elif token!=rec.USDC:require(deltas[token]>=0, 'protected volatile inventory spent')
    collected={a:deltas[a]+minted[k]+(params[3] if k==source else -output)
               for k,a in enumerate(pair)}
    require(all(n>=0 for n in collected.values()), 'unattributed burn debit')
    if oc.ZERO in pair:
        native_witness(receipt,manager,approved['operator'],before[oc.ZERO],after[oc.ZERO])
    service_reconciliation._events(receipt,manager,old,new,'RECENTER',deltas[rec.USDC],
        params,deltas,protocol_fee=protocol)
    moved='0x'+oc.digest(b'LiquidityMoved(bytes32,bytes32,uint128)')
    moves=[log for log in receipt['logs'] if log['address']==manager and log['topics'][:1]==[moved]]
    require(len(moves)==1 and moves[0]['topics']==[moved,salt,salt]
        and oc.words(moves[0]['data'],1)==[int(old['liquidity'])], 'source pull event mismatch')
    # LiquidityMoved contains liquidityPulled, NOT the new position's liquidity.
    return {'version':'goalsafe_actual_capped_v1','digest':receipt['transactionHash'][2:],
        'block_hash':head['hash'],'block':head['number'],'salt':salt,
        'calldata_hash':'0x'+oc.digest(bytes.fromhex(approved['calldata'][2:])),
        'positions':actual,'balances':after,'balances_before':before,'mint_raw':list(minted),
        'swap_output_raw':output,'collected_raw':collected}
