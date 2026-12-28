"""Independent Python validation of the public move inspection payload.

Node repeats the envelope, canonical ABI, funding and cap checks independently.
This verifier never accepts a boolean permission and never accesses key material.
"""
import re

import oracle_check as oc


def require(ok):
    if not ok:
        raise ValueError('unsigned move Python validation rejected')


def quantity(n, bits=256):
    require(type(n) is str and re.fullmatch(r'0|[1-9][0-9]*', n) is not None and len(n) <= 78)
    value = int(n)
    require(value < 2**bits)
    return value


def fixed(n, size):
    require(type(n) is str and re.fullmatch('0x[0-9a-f]{'+str(size*2)+'}', n) is not None)
    return n


def min_out(intent):
    """Independent 0.1% oracle floor; quote/depth/gas gates remain in mandate."""
    w = [int(n,16) for n in intent['words']]
    source = 0 if w[6] else 1
    output = 1-source
    decimals = (18,6) if int(intent['currency0'],16) == 0 else (6,8)
    prices = [quantity(intent['price'+str(k)+'_e18']) for k in (0,1)]
    numerator = w[7]*prices[source]*999*10**decimals[output]
    denominator = 1000*prices[output]*10**decimals[source]
    require(w[9] >= (numerator+denominator-1)//denominator)


def validate(transaction, approved, intent, snapshot, manager, operator):
    import signer

    i, s = intent, snapshot
    require(set(i) == {'manager','operator','implementation','block_number','block_hash','block_timestamp',
        'expires_at','calldata_hash','words','currency0','currency1','fee','tick_spacing','hooks',
        'price0_e18','price1_e18','spendable0','spendable1','sibling_usd_e18',
        'max_gas','max_fee','max_priority','gas_budget_wei'})
    require(set(s) == {'chain_id','manager','operator','implementation','manager_code','block_number',
        'block_hash','block_timestamp','now','source_salt','source_liquidity','pool_id'})
    impl = '0x3e861c49e824c06067f9198d8d5f0cb7a2f110d3'
    require(i['manager'] == s['manager'] == manager and i['operator'] == s['operator'] == operator)
    for address in (manager, operator):
        require(int(fixed(address, 20), 16) > 0)
    require(i['implementation'] == s['implementation'] == impl and manager != impl)
    require(s['manager_code'] == '0x363d3d373d3d3d363d73'+impl[2:]+'5af43d82803e903d91602b57fd5bf3')
    require(quantity(s['chain_id'], 64) == 8453)
    for key in ('block_number', 'block_timestamp'):
        require(i[key] == s[key] and quantity(i[key], 64) > 0)
    require(fixed(i['block_hash'], 32) == s['block_hash'] and int(i['block_hash'], 16) > 0)
    now, timestamp = quantity(s['now'], 64), quantity(s['block_timestamp'], 64)
    require(timestamp <= now <= timestamp+120 and now < quantity(i['expires_at'], 64))
    eth, usdc, btc = '0x'+'0'*40, '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913', '0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf'
    a, b = fixed(i['currency0'], 20), fixed(i['currency1'], 20)
    require((a, b) in ((eth, usdc), (usdc, btc)) and i['hooks'] == eth)
    fee, spacing = quantity(i['fee'], 24), quantity(i['tick_spacing'], 15)
    require(fee <= 1000000 and spacing > 0)
    pool = b''.join(n.to_bytes(32, 'big') for n in (int(a,16), int(b,16), fee, spacing, 0))
    require(type(i['words']) is list and len(i['words']) == 13)
    w = [int(fixed(n,32),16) for n in i['words']]
    require(w[0] == w[3] and 0 < w[1] < 2**128 and i['words'][0] == s['source_salt']
        and w[1] == quantity(s['source_liquidity'],128)
        and i['words'][2] == s['pool_id'] == '0x'+oc.digest(pool))
    lo, hi = (n-2**256 if n >= 2**255 else n for n in w[4:6])
    require(-887272 <= lo < hi <= 887272 and lo % spacing == hi % spacing == 0
        and w[6] in (0,1) and 0 < w[7] < 2**256 and 0 < w[9] < 2**256
        and 4295128739 < w[8] < 1461446703485210103287273052203988822378723970342
        and 0 < w[12] < 2**128 and w[10]+w[11] > 0)
    prices = [quantity(i['price'+str(k)+'_e18']) for k in (0,1)]
    require(all(p > 0 for p in prices))
    decimals = (18,6) if a == eth else (6,8)
    usd = sum((n*p+10**d-1)//10**d for n,p,d in zip(w[10:12],prices,decimals))
    require(usd <= 40*10**18 and usd+quantity(i['sibling_usd_e18']) <= 50*10**18)
    spendable = [quantity(i['spendable'+str(k)]) for k in (0,1)]
    require(w[10]+(w[7] if w[6] else 0) <= spendable[0]+(0 if w[6] else w[9])
        and w[11]+(0 if w[6] else w[7]) <= spendable[1]+(w[9] if w[6] else 0))
    data = '0xf959740c'+''.join(x[2:] for x in i['words'])
    require('0x'+oc.digest(bytes.fromhex(data[2:])) == fixed(i['calldata_hash'],32))
    require(type(transaction) is dict and type(approved) is dict and transaction == approved
        and all(type(transaction[k]) is type(approved[k]) for k in transaction))
    for tx in (transaction, approved):
        require(set(tx) == signer._FIELDS)
        require(all(type(tx[k]) is int and tx[k] >= 0 for k in signer._QUANTITIES))
        require(tx['type'] == 2 and tx['chainId'] == 8453 and tx['value'] == 0
            and type(tx['accessList']) is list and tx['accessList'] == []
            and tx['to'] == manager and tx['data'] == data and tx['nonce'] < 2**53)
        require(0 < tx['gasLimit'] < 2**64 and 0 < tx['maxFeePerGas'] < 2**256
            and 0 <= tx['maxPriorityFeePerGas'] <= tx['maxFeePerGas'])
        require(tx['gasLimit'] <= quantity(i['max_gas'],64)
            and tx['maxFeePerGas'] <= quantity(i['max_fee'])
            and tx['maxPriorityFeePerGas'] <= quantity(i['max_priority'])
            and tx['gasLimit']*tx['maxFeePerGas'] <= quantity(i['gas_budget_wei']))
