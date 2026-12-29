"""TOPUP public evidence contract (no RPC, keys, journal or execution authority).

policy(candidate, mandate, manager, operator) -> certificate for policy['topup'].
Caller MUST also pass action='TOPUP', operation='allocate' to every signer API.
Neither action nor evidence may be inferred from AI output or the transaction.

candidate: action='TOPUP', principal=int(0), calldata=canonical one-leg allocate,
block=int, block_hash=lowercase bytes32, expected_postconditions (see policy).
mandate: independently authenticated complete=True, critical=False, action='TOPUP',
chain_id=8453, manager/operator, calldata, block_hash, checked_at/expires_at=int,
and topup_signing containing the exact public certificate schema below, WITHOUT
version. No candidate allocation/forecast/free-balance flag grants authority.

Certificate keys: version; manager/operator; implementation/manager_code (pinned
Volatile clone); block_number/block_hash/block_timestamp/now/expires_at; pool;
position; price0_e18/price1_e18; confirmed_usdc_raw/free_usdc_raw;
old_usd_e18/sibling_usd_e18; max_gas/max_fee/max_priority; costs; calldata.
All numeric certificate values are canonical unsigned decimal strings, except
position.tick_lower/tick_upper are strict Python int / Node safe integers.
Pool: currency0/currency1/fee/tick_spacing/hooks. Position: salt/pool_id,
tick_lower/tick_upper/liquidity/opened_at (the incumbent, NOT projected state).
Prices and exposure are conservative, authenticated current USD bounds, 1e18
scale. Old/sibling exposure must come from the independent admission/refresh,
not the proposal's allocation. Confirmed USDC is free documented principal only,
excluding all collected/uncollected fees, gifts and hoped-for releases; free USDC
is actual manager idle at the same pin. Mandate owns authenticity, capital replay,
risk/depth/oracle/forecast/cooldown and settlement. This offline boundary cannot
prove RPC honesty, evidence freshness relative to a real chain, future valuations
or inclusion costs. Refresh the evidence in the caller before sign and dispatch.

costs exactly matches bounded_signing's seven public decimal-string fields.
The signed envelope, gross USDC debit, caps, oracle minOut and full network/loss
ceiling are independently rechecked in Python and Node BEFORE any FD is read.
No removal, second leg, range change, old volatile funding or fee credit exists.
"""
from copy import deepcopy

import oracle_check as oc
import unsigned_checks as uc

VERSION = 'goalsafe_bounded_topup_v1'
ZERO = '0x' + '0'*40
USDC = '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'
BTC = '0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf'
IMPL = '0x3e861c49e824c06067f9198d8d5f0cb7a2f110d3'
KEYS = {'version','manager','operator','implementation','manager_code','block_number',
        'block_hash','block_timestamp','now','expires_at','pool','position','price0_e18',
        'price1_e18','confirmed_usdc_raw','free_usdc_raw','old_usd_e18','sibling_usd_e18',
        'max_gas','max_fee','max_priority','costs','calldata'}
COST_KEYS = {'network_budget_wei','l1_upper_wei','operator_upper_wei','eth_usd_e8',
             'remaining_budget_wei','all_in_limit_e18','observed_loss_e18'}


def require(ok):
    if not ok:
        raise ValueError('TOPUP signing policy rejected')


def exact(value, keys):
    require(type(value) is dict and set(value) == keys)


def decode(data):
    import shadow

    require(type(data) is str and data.startswith(shadow.encode(shadow.ALLOC)[:10])
            and len(data) == 10+13*64)
    require(data == data.lower())
    try:
        raw = [int(uc.fixed('0x'+data[k:k+64],32),16) for k in range(10,len(data),64)]
    except (ValueError,TypeError):
        raise ValueError('TOPUP signing policy rejected') from None
    require(raw[:2] == [32,1])
    w = raw[2:]
    for k in (2,3):
        w[k] = w[k]-2**256 if w[k] >= 2**255 else w[k]
    require(-887272 <= w[2] < w[3] <= 887272 and w[4] in (0,1)
            and 0 < w[5] < 2**127 and 0 < w[7] < 2**127
            and 4295128739 < w[6] < 1461446703485210103287273052203988822378723970342
            and all(0 < n < 2**127 for n in w[8:10]) and 0 < w[10] < 2**127)
    require(shadow.encode(shadow.ALLOC,32,1,*w) == data)
    return w


def validate(transaction, approved, manager, operator, certificate):
    import signer

    b = certificate
    exact(b, KEYS)
    require(b['version'] == VERSION)
    for address in (manager,operator):
        require(int(uc.fixed(address,20),16) > 0)
    require(b['manager'] == manager and b['operator'] == operator and manager != IMPL)
    require(b['implementation'] == IMPL and b['manager_code'] ==
            '0x363d3d373d3d3d363d73'+IMPL[2:]+'5af43d82803e903d91602b57fd5bf3')
    require(uc.quantity(b['block_number'],64) > 0 and int(uc.fixed(b['block_hash'],32),16) > 0)
    stamp, now, expiry = (uc.quantity(b[k],64) for k in ('block_timestamp','now','expires_at'))
    require(0 < stamp <= now <= stamp+120 and 0 < expiry-now <= 60)
    p, pos = b['pool'], b['position']
    exact(p, {'currency0','currency1','fee','tick_spacing','hooks'})
    exact(pos, {'salt','pool_id','tick_lower','tick_upper','liquidity','opened_at'})
    a, c = (uc.fixed(p['currency'+str(k)],20) for k in (0,1))
    require((a,c) in ((ZERO,USDC),(USDC,BTC)) and p['hooks'] == ZERO)
    fee, spacing = uc.quantity(p['fee'],24), uc.quantity(p['tick_spacing'],15)
    require(fee <= 1000000 and spacing > 0)
    pool = b''.join(n.to_bytes(32,'big') for n in (int(a,16),int(c,16),fee,spacing,0))
    require(pos['pool_id'] == '0x'+oc.digest(pool))
    require(int(uc.fixed(pos['salt'],32),16) > 0)
    require(0 < uc.quantity(pos['liquidity'],128) < 2**128
            and 0 < uc.quantity(pos['opened_at'],64) <= stamp)
    require(all(type(pos[k]) is int for k in ('tick_lower','tick_upper')))
    w = decode(b['calldata'])
    require(w[:4] == [int(pos['pool_id'],16),int(pos['salt'],16),pos['tick_lower'],pos['tick_upper']]
            and w[2] % spacing == w[3] % spacing == 0)
    require(uc.quantity(pos['liquidity'],128)+w[10] < 2**128)
    source = 0 if w[4] else 1
    require((a,c)[source] == USDC and w[8+1-source] <= w[7])
    gross = w[5]+w[8+source]
    require(gross <= min(uc.quantity(b['confirmed_usdc_raw']),uc.quantity(b['free_usdc_raw'])))
    decimals = (18,6) if a == ZERO else (6,8)
    prices = [uc.quantity(b['price'+str(k)+'_e18']) for k in (0,1)]
    require(all(n > 0 for n in prices))
    ceil = lambda x,y: (x+y-1)//y
    out = 1-source
    require(w[7] >= ceil(w[5]*prices[source]*999*10**decimals[out],
                          1000*prices[out]*10**decimals[source]))
    increment = sum(ceil(n*p,10**d) for n,p,d in zip(w[8:10],prices,decimals))
    old, sibling = uc.quantity(b['old_usd_e18']),uc.quantity(b['sibling_usd_e18'])
    # Do not let conversion loss create headroom: bound gross stable principal
    # as well as the per-token mint ceiling, without credit for incumbent fees.
    incremental_bound = max(increment,ceil(gross*prices[source],10**decimals[source]))
    require(old > 0 and old+incremental_bound <= 40*10**18
            and old+sibling+incremental_bound <= 50*10**18)
    require(type(transaction) is dict and type(approved) is dict and transaction == approved
            and all(type(transaction[k]) is type(approved[k]) for k in transaction))
    for tx in (transaction,approved):
        require(set(tx) == signer._FIELDS)
        require(all(type(tx[k]) is int and tx[k] >= 0 for k in signer._QUANTITIES))
        require(tx['type'] == 2 and tx['chainId'] == 8453 and tx['value'] == 0
                and type(tx['accessList']) is list and tx['accessList'] == []
                and tx['to'] == manager and tx['data'] == b['calldata'] and tx['nonce'] < 2**53)
        require(0 < tx['gasLimit'] <= uc.quantity(b['max_gas'],64)
                and 0 < tx['maxFeePerGas'] <= uc.quantity(b['max_fee'])
                and 0 <= tx['maxPriorityFeePerGas'] <= min(tx['maxFeePerGas'],uc.quantity(b['max_priority'])))
    exact(b['costs'],COST_KEYS)
    n = {k:uc.quantity(v) for k,v in b['costs'].items()}
    network = n['network_budget_wei']
    require(n['l1_upper_wei'] > 0 and n['eth_usd_e8'] > 0)
    require(transaction['gasLimit']*transaction['maxFeePerGas'] +
            2*(n['l1_upper_wei']+n['operator_upper_wei']) <= network)
    require(0 < network <= n['remaining_budget_wei'] <= 10**15 and network*n['eth_usd_e8'] <= 10**24)
    dust = sum(ceil(p,10**d) for p,d in zip(prices,decimals))
    worst = max(0,ceil(w[5]*prices[source],10**decimals[source])
                - w[7]*prices[out]//10**decimals[out]+dust)
    require(ceil(network*n['eth_usd_e8'],10**8)+max(worst,n['observed_loss_e18']) <= n['all_in_limit_e18'])
    return {'validation':VERSION,'calldata_hash':'0x'+oc.digest(bytes.fromhex(b['calldata'][2:])),
            'block_hash':b['block_hash'],'expires_at':b['expires_at']}


def policy(candidate, mandate, manager, operator):
    """Build from authenticated independent mandate, not OPEN policy or AI flags."""
    require(type(candidate) is dict and type(mandate) is dict)
    require(candidate.get('action') == mandate.get('action') == 'TOPUP'
            and type(candidate.get('principal')) is int and candidate['principal'] == 0)
    require(mandate.get('complete') is True and mandate.get('critical') is False
            and type(mandate.get('chain_id')) is int and mandate['chain_id'] == 8453
            and mandate.get('manager') == manager and mandate.get('operator') == operator)
    evidence = mandate.get('topup_signing')
    exact(evidence,KEYS-{'version'})
    b = {'version':VERSION, **deepcopy(evidence)}
    require(candidate.get('calldata') == mandate.get('calldata') == b['calldata']
            and candidate.get('block_hash') == mandate.get('block_hash') == b['block_hash']
            and type(candidate.get('block')) is int and candidate['block'] == uc.quantity(b['block_number'],64))
    require(type(mandate.get('checked_at')) is int and mandate['checked_at'] == uc.quantity(b['now'],64)
            and type(mandate.get('expires_at')) is int and mandate['expires_at'] == uc.quantity(b['expires_at'],64))
    w = decode(b['calldata'])
    pos = b['position']
    expected = dict(salt=pos['salt'],pool_id=pos['pool_id'],tick_lower=pos['tick_lower'],
        tick_upper=pos['tick_upper'],opened_at=uc.quantity(pos['opened_at'],64),
        min_liquidity=w[10],amount0_desired=w[8],amount1_desired=w[9],
        max_usdc_debit_raw=w[5]+w[8+(0 if w[4] else 1)],swap_amount_in=w[5],
        min_amount_out=w[7],other_positions_unchanged=True)
    post = candidate.get('expected_postconditions')
    require(type(post) is dict and post == expected and set(post) == set(expected)
            and all(type(post[k]) is type(v) for k,v in expected.items()))
    # Full envelope validation is performed once the controller prepares it.
    # Structural certificate validation still runs here using public envelope limits.
    tx = dict(type=2,chainId=8453,nonce=0,gasLimit=uc.quantity(b['max_gas'],64),
        maxFeePerGas=uc.quantity(b['max_fee']),maxPriorityFeePerGas=uc.quantity(b['max_priority']),
        to=manager,value=0,data=b['calldata'],accessList=[])
    validate(tx,tx,manager,operator,b)
    return b
