"""Synthetic RPC ABI plus real temporary SQLite; no verification mocks/network."""
import json
import sqlite3
import tempfile
import unittest
from copy import deepcopy
from decimal import Decimal as D
from pathlib import Path
from unittest.mock import patch

import capital_origin as origin
import capped_recenter as cr
import decision
import inventory
import oracle_check as oc
import reconciliation as rec
import service_capital as capital
import service_provider as sp
import servicing
import valuation

MANAGER='0x'+'1'*40
OPERATOR='0x'+'2'*40
DONOR='0x'+'3'*40
BTC=valuation.TOKENS['cbBTC']


def encoded(*numbers):
    return '0x'+''.join(format(n%2**256,'064x') for n in numbers)


def topic(address):
    return encoded(int(address,16))


class Chain:
    def __init__(self):
        self.current=400
        self.positions=[]
        self.receipts={}
        self.txs={}
        self.intents=[]
        self.rows=[]
        self.service=None
        self.fault=None
        self.calls=[]
        self.root=self.receipt(100,9)
        self.add_log(self.root,rec.USDC,[origin.TRANSFER,topic(DONOR),topic(MANAGER)],encoded(50_000_000))
        for nonce,(h,stable,volatile,lo,hi,liq,spend) in enumerate((
                (200,rec.USDC,oc.ZERO,-200400,-200280,10**10,25_004_232),
                (300,rec.USDC,BTC,-57120,-57000,10**7,3_900_097))):
            c0,c1=sorted((stable,volatile),key=lambda a:int(a,16))
            raw=encoded(int(c0,16),int(c1,16),500,60,0,lo,hi,liq,100000+h)
            row=inventory.decode_position(raw); row['salt']=encoded(nonce+7)
            self.positions.append(row)
            direction=c0==rec.USDC
            sqrt=valuation.sqrt_at_tick((lo+hi)//2)
            minted=decision._amounts(liq,lo,hi,sqrt)
            swap_input=spend-minted[0 if direction else 1]
            leg=dict(zip(rec.LEG_FIELDS,(row['pool_id'],row['salt'],lo,hi,direction,swap_input,
                sqrt,1,10**15,10**15,1)))
            expected={k:leg[k] for k in ('pool_id','salt','tick_lower','tick_upper')}
            expected.update(liquidity_min=1,liquidity_max=liq)
            data='0x'+oc.digest(rec.ALLOCATE.encode())[:8]+encoded(32,1,*[int(leg[k],16) if isinstance(leg[k],str) else int(leg[k]) for k in rec.LEG_FIELDS])[2:]
            m={'action':'OPEN','manager':MANAGER,'operator':OPERATOR,'chain_id':8453,
                'approved_leg':leg,'expected_position':expected}
            r=self.receipt(h,nonce+1)
            self.add_log(r,inventory.POOL_MANAGER,['0x'+oc.digest(b'Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)'),row['pool_id'],topic(MANAGER)],
                encoded(*((-swap_input,10**15) if direction else (10**15,-swap_input)),leg['swap_price_limit'],10**18,(lo+hi)//2,500))
            self.add_log(r,inventory.POOL_MANAGER,['0x'+oc.digest(b'ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)'),row['pool_id'],topic(MANAGER)],encoded(lo,hi,liq,nonce+7))
            self.add_log(r,rec.USDC,[origin.TRANSFER,topic(MANAGER),topic(inventory.POOL_MANAGER)],encoded(spend))
            self.add_log(r,MANAGER,['0x'+oc.digest(b'Allocated(uint256)')],encoded(1))
            self.record(nonce,r,m,data,spend)

    def head(self,h):
        return {'number':hex(h),'hash':encoded(h),'parentHash':encoded(h-1),'timestamp':hex(100000+h)}

    def receipt(self,h,ident):
        r={'transactionHash':encoded(10000+ident),'blockHash':encoded(h),'blockNumber':hex(h),
            'transactionIndex':'0x0','from':OPERATOR,'to':MANAGER,'type':'0x2','status':'0x1',
            'gasUsed':hex(21000),'effectiveGasPrice':'0x2','l1Fee':'0x7',
            'operatorFeeScalar':'0x0','operatorFeeConstant':'0x5','logs':[]}
        self.receipts[r['transactionHash']]=r
        return r

    def add_log(self,r,address,topics,data):
        log={k:r[k] for k in ('transactionHash','blockHash','blockNumber','transactionIndex')}
        log.update(address=address,topics=topics,data=data,removed=False,logIndex=hex(len(r['logs'])))
        r['logs'].append(log)

    def record(self,nonce,r,m,data,principal):
        h=int(r['blockNumber'],16)
        tx={'to':MANAGER,'chainId':8453,'nonce':nonce,'data':data}
        self.intents.append((r['transactionHash'][2:],json.dumps({'mandate':m,'transaction':tx})))
        self.rows.append((r['transactionHash'][2:],nonce,1000000,1,principal,100000+h,42012,1))
        self.txs[r['transactionHash']]={**{k:r[k] for k in ('blockNumber','blockHash','transactionIndex','from','to','type')},
            'hash':r['transactionHash'],'chainId':hex(8453),'nonce':hex(nonce),'input':data,'value':'0x0','accessList':[]}

    def position_rows(self,h):
        rows=deepcopy(self.positions[:int(h>=200)+int(h>=300)])
        if self.service and h>=500:
            rows=self.service['expected_service']['positions']
        return deepcopy(rows)

    def balance(self,token,h):
        if token==rec.USDC:
            total=0
            for receipt in self.receipts.values():
                if int(receipt['blockNumber'],16)>h: continue
                for l in receipt['logs']:
                    if l['address']==token and l['topics'][0]==origin.TRANSFER:
                        total+=int(l['data'],16)*((l['topics'][2]==topic(MANAGER))-(l['topics'][1]==topic(MANAGER)))
            return total+(1 if self.fault=='balance' and h==self.current else 0)
        if self.service and h>=500:
            return self.service['expected_service']['balances'][token]
        return 10**15 if token==oc.ZERO else 100 if token==BTC else 0

    def __call__(self,method,args):
        self.calls.append((method,deepcopy(args)))
        if method=='eth_chainId': return hex(8453)
        if method=='eth_getBlockByNumber': return self.head(self.current if args[0] in ('safe','latest') else int(args[0],16))
        if method=='eth_getTransactionReceipt':
            r=deepcopy(self.receipts[args[0]])
            if self.fault=='fee': r.pop('l1Fee')
            if self.fault=='receipt': r['blockHash']=encoded(99999)
            if self.fault=='status': r['status']='0x0'
            return r
        if method=='eth_getTransactionByHash':
            tx=deepcopy(self.txs[args[0]])
            if self.fault=='value': tx['value']='0x1'
            return tx
        if method=='eth_getLogs':
            f=args[0]; rows=[]
            for receipt in self.receipts.values():
                h=int(receipt['blockNumber'],16)
                if not int(f['fromBlock'],16)<=h<=int(f['toBlock'],16): continue
                for log in receipt['logs']:
                    if log['address']==f['address'] and all(t is None or t==log['topics'][i] for i,t in enumerate(f['topics'])):
                        rows.append(deepcopy(log))
            if self.fault=='missing_log' and int(f['toBlock'],16)>100:
                rows=[l for l in rows if l['transactionHash']!='0x'+self.rows[0][0]]
            return rows
        if method=='eth_getCode': return inventory.CLONE_CODE
        if method=='eth_getBalance': return hex(self.balance(oc.ZERO,int(args[1],16)))
        assert method=='eth_call','non-read RPC'
        call,pin=args; h=int(pin,16); selector=call['data'][:10]
        words=[int(call['data'][i:i+64],16) for i in range(10,len(call['data']),64)]
        def sig(s): return sp.data(s)[:10]
        if selector==sig('balanceOf(address)'): return encoded(self.balance(call['to'],h))
        if selector==sig('isJovian()'): return encoded(1)
        if selector==sig('getOperatorFee(uint256)'): return encoded(5)
        rows=self.position_rows(h)
        if selector==sig('POOL_MANAGER()'): return topic(inventory.POOL_MANAGER)
        if selector==sig('openPositionCount()'): return encoded(len(rows))
        if selector==sig('openSalts(uint256)'): return rows[words[0]]['salt']
        if selector==sig('positionOf(bytes32)'):
            row=next(p for p in rows if int(p['salt'],16)==words[0])
            return encoded(int(row['currency0'],16),int(row['currency1'],16),row['fee'],row['tick_spacing'],0,
                row['tick_lower'],row['tick_upper'],int(row['liquidity']),row['opened_at'])
        if selector==sig('extsload(bytes32)'):
            row=next(p for p in rows if int(oc.digest(bytes.fromhex(p['pool_id'][2:])+(6).to_bytes(32,'big')),16)==words[0])
            tick=(-200340 if row['currency0']==oc.ZERO else -57060)
            return encoded(valuation.sqrt_at_tick(tick)+(tick%2**24)*2**160+500*2**208)
        raise AssertionError('unsupported ABI')

    def value(self,h):
        inv=origin.JournalSource._inventory(MANAGER,self.head(h),self)
        prices={'ETH':D(2000),'USDC':D(1),'cbBTC':D(30000),'USDT':D(1)}
        lp=dict.fromkeys(prices,0); valued=[]
        for p in inv['positions']:
            symbols=[next(s for s,a in valuation.TOKENS.items() if a==p[k]) for k in ('currency0','currency1')]
            sqrt=valuation.sqrt_at_tick(-200340 if symbols[0]=='ETH' else -57060)
            amounts=valuation.principal_amounts(int(p['liquidity']),p['tick_lower'],p['tick_upper'],sqrt)
            dollars=sum(D(n)*prices[s]/10**valuation.DECIMALS[s] for s,n in zip(symbols,amounts))
            for s,n in zip(symbols,amounts): lp[s]+=n
            valued.append({'salt':p['salt'],'pool_id':p['pool_id'],'status':'valued_principal','symbols':symbols,
                'sqrt_price_x96':str(sqrt),'principal_raw':list(map(str,amounts)),'principal_usd':str(dollars)})
        assets={s:{'free_raw':str(self.balance(a,h)),'lp_principal_raw':str(lp[s]),'price_usd':str(prices[s]),'oracle':{'usable':True}} for s,a in valuation.TOKENS.items()}
        total=sum((D(a['free_raw'])+D(a['lp_principal_raw']))*prices[s]/10**valuation.DECIMALS[s] for s,a in assets.items())
        return inv,{'status':'complete','block':h,'block_hash':encoded(h),'open_position_count':len(valued),
            'positions':valued,'principal_usd':str(total),'assets':assets}

    def move(self):
        inv,value=self.value(400); row=inv['positions'][0]
        sqrt=valuation.sqrt_at_tick(-200340)
        params=(-200460,-200220,False,1_000_000,sqrt+1,2*10**14,10**14,1_000_000,1)
        plan=cr.build(servicing._context(MANAGER,OPERATOR,inv),servicing._position(row),row['salt'],params)
        data=cr.call(plan)['data']
        positions=deepcopy(inv['positions']); new=positions.pop(0)
        new['liquidity']=str(10**9); new['opened_at']=100500
        new['tick_lower'],new['tick_upper']=params[:2]; positions.append(new)
        released=valuation.principal_amounts(int(row['liquidity']),row['tick_lower'],row['tick_upper'],sqrt)
        minted=decision._amounts(10**9,params[0],params[1],sqrt)
        after={a:self.balance(a,400) for a in valuation.TOKENS.values()}
        after[oc.ZERO]+=released[0]+2*10**14-minted[0]
        after[rec.USDC]+=released[1]-1_000_000-minted[1]
        outcome={'positions':positions,'balances':after,'balances_before':{a:self.balance(a,400) for a in after},'swap_params':list(params)}
        m={'action':'RECENTER','manager':MANAGER,'operator':OPERATOR,'chain_id':8453,'calldata':data,
            'prior_positions':inv['positions'],'expected_service':outcome}
        candidate={'action':'RECENTER','calldata':data,'principal':0,'allocation':{'target_usd':'40'}}
        self.service=m
        r=self.receipt(500,3)
        modify='0x'+oc.digest(b'ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)')
        swap='0x'+oc.digest(b'Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)')
        ts=[modify,row['pool_id'],topic(MANAGER)]
        self.add_log(r,inventory.POOL_MANAGER,ts,encoded(row['tick_lower'],row['tick_upper'],-int(row['liquidity']),7))
        self.add_log(r,inventory.POOL_MANAGER,[swap,row['pool_id'],topic(MANAGER)],encoded(2*10**14,-1_000_000,sqrt,10**18,-200340,500))
        self.add_log(r,inventory.POOL_MANAGER,ts,encoded(new['tick_lower'],new['tick_upper'],int(new['liquidity']),7))
        native_before=outcome['balances_before'][oc.ZERO]
        native_after=after[oc.ZERO]
        if native_after>native_before:
            # Pinned BaseLPManager receive/fixEtherBalance are mandatory local
            # witnesses; the older fixture predates that canonical verifier.
            self.add_log(r,MANAGER,['0x'+oc.digest(b'EtherReceived(uint256,uint256,address)'),
                encoded(native_after),encoded(native_after-native_before),topic(inventory.POOL_MANAGER)],'0x')
        net=after[rec.USDC]-self.balance(rec.USDC,400)
        self.add_log(r,rec.USDC,[origin.TRANSFER,topic(inventory.POOL_MANAGER) if net>0 else topic(MANAGER),topic(MANAGER) if net>0 else topic(inventory.POOL_MANAGER)],encoded(abs(net)))
        self.add_log(r,MANAGER,['0x'+oc.digest(b'LiquidityMoved(bytes32,bytes32,uint128)'),row['salt'],row['salt']],encoded(int(row['liquidity'])))
        if native_after>native_before:
            self.add_log(r,MANAGER,['0x'+oc.digest(b'EtherBalanceChanged(uint256,uint256,uint256,address)'),
                encoded(native_before),encoded(native_after),encoded(0)],topic(OPERATOR))
        self.record(2,r,m,data,0)
        return candidate,m,inv,value


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path.home()); self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/'journal.sqlite'; self.chain=Chain()
        self.db=sqlite3.connect(self.path); self.addCleanup(self.db.close)
        self.db.executescript('CREATE TABLE controller_identity(manager TEXT,operator TEXT);'
            'CREATE TABLE controller_intents(digest TEXT,payload TEXT,stage TEXT);'
            'CREATE TABLE orders(digest TEXT,nonce INTEGER,ceiling INTEGER,price INTEGER,principal INTEGER,confirmed INTEGER,paid INTEGER,success INTEGER);')
        self.db.execute('INSERT INTO controller_identity VALUES(?,?)',(MANAGER,OPERATOR))
        self.sync()
        self.source=origin.JournalSource(self.path,rpc=self.chain,funding_block=100)
        self.network=patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden'))
        self.network.start(); self.addCleanup(self.network.stop)

    def sync(self):
        self.db.execute('DELETE FROM controller_intents'); self.db.execute('DELETE FROM orders')
        self.db.executemany('INSERT INTO controller_intents VALUES(?,?,\'settled\')',self.chain.intents)
        self.db.executemany('INSERT INTO orders VALUES(?,?,?,?,?,?,?,?)',self.chain.rows); self.db.commit()

    def enroll(self):
        inv,value=self.chain.value(400)
        capital.enroll(self.db,MANAGER,OPERATOR,inv,value,confirmed_usd='50',origin=self.source)
        return capital.Capital(self.db,MANAGER,OPERATOR,origin=self.source)






















if __name__=='__main__':
    unittest.main()
