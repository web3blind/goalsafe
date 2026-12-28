"""Conservative USDC principal recycling from canonical actual capped outcomes.

Only documented USDC mint basis can return. Fees/volatile principal are never
new allowance. Burn valuation requires the original complete block Swap fence.
"""
import decision
import inventory
import oracle_check as oc
import recenter_swap
import reconciliation as rec
import valuation

SWAP='0x'+oc.digest(b'Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)')


class BurnPriceUnknown(ValueError):
    """Unknown burn witness; only stabilized origin proof can latch review."""
    def __init__(self, message, *, price_fence):
        super().__init__(message)
        self.price_fence = price_fence


def require(ok, reason):
    if not ok:
        raise ValueError('capital return: '+reason)


def burn_state(receipt, old, manager, parent, rpc, protocol_fee_expected):
    query={'address':inventory.POOL_MANAGER,'fromBlock':receipt['blockNumber'],
           'toBlock':receipt['blockNumber'],'topics':[SWAP,old['pool_id']]}
    logs=rpc('eth_getLogs',[query])
    require(isinstance(logs,list) and 1<=len(logs)<=256, 'complete burn price fence required')
    selected=[l for l in receipt['logs'] if l['address']==inventory.POOL_MANAGER
              and l['topics'][:2]==[SWAP,old['pool_id']]]
    require(len(selected)==1 and selected[0] in logs, 'missing selected swap')
    seen=set()
    for log in logs:
        require(log.get('removed') is False and log['blockHash']==receipt['blockHash']
                and log['blockNumber']==receipt['blockNumber']
                and log['address']==inventory.POOL_MANAGER
                and log['topics'][:2]==[SWAP,old['pool_id']], 'invalid price fence log')
        key=(log['transactionHash'],log['logIndex'])
        require(key not in seen, 'duplicate price fence'); seen.add(key)
        rec.hash32(log['transactionHash'])
        rec.quantity(log['transactionIndex'])
        oc.words(log['data'],6)
        require(len(log['topics'])==3, 'invalid price fence topics')
        rec.hash32(log['topics'][2])
    if any(rec.quantity(log['logIndex'])<rec.quantity(selected[0]['logIndex']) for log in logs):
        raise BurnPriceUnknown('earlier pool swap makes burn price unknown',
                               price_fence={'query':query,'logs':logs})
    slot=int(oc.digest(bytes.fromhex(old['pool_id'][2:])+(6).to_bytes(32,'big')),16)
    word=oc.words(inventory.read(inventory.POOL_MANAGER,'extsload(bytes32)',parent['number'],
                                 (slot,),rpc=rpc),1)[0]
    sqrt=word%2**160
    protocol_fee=(word >> 184) & (2**24-1)
    require(sqrt>0 and word>>208==old['fee'] and protocol_fee==protocol_fee_expected,
            'invalid burn slot0')
    return sqrt, protocol_fee, {'query':query,'logs':logs}


def confirmed(receipt, plan, mandate, manager, parent, rpc, basis, actual_service=None):
    old=next(p for p in mandate['prior_positions'] if p['salt']==plan.salt)
    if actual_service is None:
        import capped_settlement
        head=rpc('eth_getBlockByNumber',[receipt['blockNumber'],False])
        def pinned(method,args):
            return head if method=='eth_getBlockByNumber' and args==['safe',False] else rpc(method,args)
        snapshot=inventory.collect(manager,rpc=pinned)
        actual_service=capped_settlement.reconstruct(mandate,receipt,manager,head,parent,rpc,snapshot)
    new=next(p for p in actual_service['positions'] if p['salt']==plan.salt)
    sqrt,protocol_fee,price_fence=burn_state(receipt,old,manager,parent,rpc,
        mandate['expected_service'].get('swap_protocol_fee',0))
    source=0 if old['currency0']==rec.USDC else 1
    released=valuation.principal_amounts(int(old['liquidity']),old['tick_lower'],old['tick_upper'],sqrt)
    burned=released[source]
    require(all(actual_service['collected_raw'][token]>=amount
                for token,amount in zip((old['currency0'],old['currency1']),released)),
            'proven burned principal not retained')
    _,post_sqrt,_=recenter_swap.swap_event(receipt['logs'],manager,old,list(plan.params),
                                         protocol_fee=protocol_fee)
    minted=decision._amounts(int(new['liquidity']),*plan.params[:2],post_sqrt)[source]
    debit=plan.params[3]+minted
    credited=min(basis,burned)
    account='0x'+format(int(manager,16),'064x')
    transfer='0x'+oc.digest(b'Transfer(address,address,uint256)')
    net=sum(oc.words(l['data'],1)[0]*((l['topics'][2]==account)-(l['topics'][1]==account))
            for l in receipt['logs'] if l['address']==rec.USDC and l['topics'][0]==transfer)
    require(net>=burned-debit, 'principal return not present in confirmed transfer')
    return {'digest':receipt['transactionHash'][2:],'salt':plan.salt,
            'burned_usdc_raw':burned,'prior_basis_raw':basis,'credited_principal_raw':credited,
            'minted_usdc_raw':minted,'actual_debit_raw':debit,
            'excluded_excess_raw':net+debit-credited,
            'price_fence':price_fence,'actual_service':actual_service}
