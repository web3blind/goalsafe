"""Receipt-local existing-salt allocate accounting, including incumbent fee carry.

FeesCollected ABI: V4PositionManager.sol ed4f5c31... line 87. BaseLPManager
_skimFees emits gross fees and rounds the 1000bps protocol cut UP. Those fees
remain free; neither the budget nor the new LP's return credits incumbent carry.
"""
from copy import deepcopy

import capped_settlement
import decision
import inventory
import oracle_check as oc
import recenter_swap
import reconciliation as rec
import valuation

FEES = '0x'+oc.digest(b'FeesCollected(bytes32,uint256,uint256)')
CUT = '0x'+oc.digest(b'ProtocolFeeTaken(address,uint256)')
MODIFY = '0x'+oc.digest(b'ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)')
ALLOCATED = '0x'+oc.digest(b'Allocated(uint256)')
TRANSFER = '0x'+oc.digest(b'Transfer(address,address,uint256)')
FORBIDDEN = {'0x'+oc.digest(s.encode()) for s in (
    'LiquidityMoved(bytes32,bytes32,uint128)', 'Reinvested(bytes32,uint128)',
    'WithdrawnTo(address,address,uint256)')}


def require(ok, reason):
    if not ok:
        raise ValueError('topup outcome: '+reason)


def accounting(plan, positions, before, after, logs, manager, operator, *, protocol_fee=0, receipt=None):
    """Same checks for a stateful simulated call and a canonical actual receipt."""
    old = plan.row
    prior = plan.prior
    require([p['salt'] for p in positions] == [p['salt'] for p in prior], 'salt registry order changed')
    rec.positions_match(positions, positions)
    require(len(positions)==len(prior), 'position count changed')
    target = next(p for p in positions if p['salt']==plan.salt)
    require(all(target[k]==old[k] for k in rec.POSITION_FIELDS), 'incumbent identity changed')
    rec._unchanged_positions([p for p in prior if p['salt']!=plan.salt],
                            [p for p in positions if p['salt']!=plan.salt])
    added = int(target['liquidity'])-int(old['liquidity'])
    require(plan.words[-1] <= added and int(target['liquidity']) < 2**128, 'increment outside signed floor')
    pair = (old['currency0'],old['currency1'])
    source = 0 if plan.words[4] else 1
    require(set(before)==set(after)==set(valuation.TOKENS.values())
            and all(type(n) is int and 0<=n<2**256 for n in [*before.values(),*after.values()]),
            'complete raw balances required')
    require(isinstance(logs,list), 'logs required')
    account='0x'+format(int(manager,16),'064x')
    pool_account='0x'+format(int(inventory.POOL_MANAGER,16),'064x')
    fees=[];cuts={};mint=[];alloc=[];net={a:0 for a in before};indices=set()
    previous_index=-1
    for i,log in enumerate(logs):
        require(isinstance(log,dict) and isinstance(log.get('topics'),list) and log['topics'], 'malformed log')
        topics=log['topics']
        for topic in topics:rec.hash32(topic)
        index=rec.quantity(log['logIndex']) if 'logIndex' in log else i
        require(index not in indices and index>previous_index, 'duplicate or reordered log index')
        indices.add(index);previous_index=index
        if receipt is not None:
            require(log.get('removed') is False and all(log.get(k)==receipt[k] for k in
                ('transactionHash','blockHash','blockNumber','transactionIndex')), 'log identity mismatch')
        if log['address']==manager:
            require(topics[0] not in FORBIDDEN, 'unexpected manager operation')
            if topics[0]==FEES:
                require(topics==[FEES,plan.salt], 'foreign fee salt')
                fees.append((i,oc.words(log['data'],2)))
            elif topics[0]==CUT:
                require(len(topics)==2, 'invalid protocol cut')
                token=oc.as_address(int(topics[1],16))
                require(token in pair and token not in cuts, 'foreign or duplicate protocol cut')
                cuts[token]=(i,oc.words(log['data'],1)[0])
            elif topics[0]==ALLOCATED:
                require(topics==[ALLOCATED] and oc.words(log['data'],1)==[1], 'allocation count')
                alloc.append(i)
        if log['address']==inventory.POOL_MANAGER and topics[0]==MODIFY and account in topics[1:]:
            require(topics==[MODIFY,old['pool_id'],account], 'foreign pool modify')
            w=oc.words(log['data'],4)
            require((inventory.narrow_signed(w[0],24),inventory.narrow_signed(w[1],24),oc.signed(w[2]),w[3])
                ==(*plan.words[2:4],added,int(plan.salt,16)), 'positive increment event mismatch')
            mint.append(i)
        if topics[0]==TRANSFER and account in topics[1:]:
            require(log['address'] in pair and log['address']!=oc.ZERO
                and len(topics)==3 and topics[1:] in ([pool_account,account],[account,pool_account]),
                'unattributed wallet transfer')
            n=oc.words(log['data'],1)[0]
            net[log['address']]+=n*((topics[2]==account)-(topics[1]==account))
    require(len(mint)==len(alloc)==1 and mint[0]<alloc[0] and len(fees)<=1, 'operation event cardinality/order')
    gross=fees[0][1] if fees else [0,0]
    require(all(type(n) is int and 0<=n<2**128 for n in gross), 'invalid gross fees')
    retained={}
    for token,n in zip(pair,gross):
        cut=(n*1000+9999)//10000
        require((token in cuts)==bool(cut) and (not cut or cuts[token][1]==cut), 'protocol cut mismatch')
        if cut:require(mint[0]<cuts[token][0]<fees[0][0], 'protocol fee order')
        retained[token]=n-cut
    if fees:require(mint[0]<fees[0][0]<alloc[0] and any(gross), 'fee realization order')
    output,sqrt,tick=recenter_swap.swap_event(logs,manager,old,list(plan.params),protocol_fee=protocol_fee)
    swap_indices=[i for i,l in enumerate(logs) if l['address']==inventory.POOL_MANAGER
        and l['topics']==[recenter_swap.SWAP,old['pool_id'],account]]
    require(len(swap_indices)==1 and swap_indices[0]<mint[0], 'swap must precede topup')
    minted=decision._amounts(added,*plan.words[2:4],sqrt)
    require(all(0<n<=cap for n,cap in zip(minted,plan.words[8:10])), 'mint exceeds signed token caps')
    require(minted[1-source]<=plan.words[7]<=output, 'preexisting volatile funding prohibited')
    for token in before:
        if token not in pair:
            require(after[token]==before[token] and net[token]==0, 'unrelated asset changed')
            continue
        i=pair.index(token)
        swap=-plan.words[5] if i==source else output
        require(after[token]==before[token]+retained[token]+swap-minted[i], 'fee/mint/balance accounting mismatch')
        if token!=oc.ZERO:require(net[token]==after[token]-before[token], 'token transfer net mismatch')
        if i!=source:require(after[token]>=before[token]+retained[token], 'old volatile inventory or carry spent')
    if oc.ZERO in pair:
        capped_settlement.native_witness({'logs':logs},manager,operator,before[oc.ZERO],after[oc.ZERO])
    debit=plan.words[5]+minted[source]
    require(debit<=plan.gross_usdc, 'gross USDC exceeded')
    return {'positions':capped_settlement.rows(positions),'balances':deepcopy(after),
        'balances_before':deepcopy(before),'salt':plan.salt,'mint_raw':list(minted),
        'added_liquidity':added,'swap_output_raw':output,'mint_sqrt_price_x96':sqrt,'mint_tick':tick,
        'retained_fees_raw':retained,'gross_fees_raw':dict(zip(pair,gross)),
        'gross_usdc_debit_raw':debit,'minted_usdc_raw':minted[source]}


def reconstruct(approved,receipt,manager,head,parent,rpc,snapshot):
    import topup

    require(approved['action']=='TOPUP' and receipt['blockHash']==head['hash']
            and receipt['blockNumber']==head['number'] and head['parentHash']==parent['hash'], 'canonical pins')
    prior=approved['prior_positions']
    def pinned(method,args):
        return parent if method=='eth_getBlockByNumber' and args==['safe',False] else rpc(method,args)
    rec._unchanged_positions(prior,inventory.collect(manager,rpc=pinned)['positions'])
    plan=topup.decode({'action':'TOPUP','calldata':approved['calldata'],'principal':0},
        {'positions':prior,'block':rec.quantity(parent['number']),'block_hash':parent['hash']},manager,approved['operator'])
    expected=approved['expected_service']
    require(list(plan.words)==expected['topup_words'] and plan.leg==approved['approved_leg']
        and plan.salt==approved['allocation_display']['salt'], 'signed leg changed')
    refresh=approved.get('service_refresh')
    if refresh:
        anchor=rpc('eth_getBlockByNumber',[refresh['block'],False])
        require(anchor['hash']==refresh['block_hash'] and anchor['number']==refresh['block']
            and rec.quantity(anchor['number'])<=rec.quantity(parent['number']), 'refresh anchor changed')
    before={a:capped_settlement.balance(rpc,manager,a,parent['number']) for a in valuation.TOKENS.values()}
    after={a:capped_settlement.balance(rpc,manager,a,head['number']) for a in valuation.TOKENS.values()}
    require(before==expected['balances_before'], 'predecessor balances changed')
    result=accounting(plan,snapshot['positions'],before,after,receipt['logs'],manager,approved['operator'],
        protocol_fee=expected['swap_protocol_fee'],receipt=receipt)
    return dict(result,version='goalsafe_actual_topup_v1',digest=receipt['transactionHash'][2:],
        block=head['number'],block_hash=head['hash'],calldata_hash='0x'+oc.digest(bytes.fromhex(approved['calldata'][2:])))
