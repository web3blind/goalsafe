"""Synthetic canonical history for legacy controller journeys, never a proof mock.

The runtime JournalSource, complete transfer scans, ABI, canonicality and SQLite
checks all run. Only raw RPC and signing/transport seams are synthetic.
"""
import json
from copy import deepcopy
import capital_origin
import decision
import inventory
import oracle_check as oc
import reconciliation as rec
import service_capital
import valuation
from test_capital_source import Chain as SourceChain, encoded, topic, MANAGER, OPERATOR


class History(SourceChain):
    def __init__(self, chain):
        self.chain=chain;self.current=10000;self.positions=[];self.receipts={};self.txs={}
        self.intents=[];self.rows=[];self.service=None;self.fault=None;self.calls=[]
        self.root=self.receipt(100,9)
        self.add_log(self.root,rec.USDC,[capital_origin.TRANSFER,topic('0x'+'3'*40),topic(MANAGER)],encoded(50_000_000))
        parts=chain.parts if hasattr(chain,'parts') else [chain]
        spent=50_000_000-chain.free[rec.USDC]
        for i,p in enumerate(parts):
            raw=encoded(*p.position)
            row=inventory.decode_position(raw);row['salt']=encoded(i+7);self.positions.append(row)
            source=0 if row['currency0']==rec.USDC else 1
            minted=decision._amounts(int(row['liquidity']),row['tick_lower'],row['tick_upper'],p.sqrt)
            debit=spent//len(parts)+(spent%len(parts) if i==0 else 0)
            amount=debit-minted[source];assert amount>0
            h=200+100*i; r=self.receipt(h,i+1)
            leg=dict(zip(rec.LEG_FIELDS,(row['pool_id'],row['salt'],row['tick_lower'],row['tick_upper'],source==0,
                        amount,p.sqrt,1,10**24,10**24,1)))
            target={k:leg[k] for k in ('pool_id','salt','tick_lower','tick_upper')}
            target.update(liquidity_min=1,liquidity_max=int(row['liquidity']))
            m={'action':'OPEN','manager':MANAGER,'operator':OPERATOR,'chain_id':8453,'approved_leg':leg,'expected_position':target}
            data='0x'+oc.digest(rec.ALLOCATE.encode())[:8]+encoded(32,1,*[int(leg[k],16) if isinstance(leg[k],str) else int(leg[k]) for k in rec.LEG_FIELDS])[2:]
            output=minted[1-source]+1
            self.add_log(r,inventory.POOL_MANAGER,['0x'+oc.digest(b'Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)'),row['pool_id'],topic(MANAGER)],
                         encoded(*((-amount,output) if source==0 else (output,-amount)),p.sqrt,10**18,p.tick,500))
            self.add_log(r,inventory.POOL_MANAGER,['0x'+oc.digest(b'ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)'),row['pool_id'],topic(MANAGER)],
                         encoded(row['tick_lower'],row['tick_upper'],int(row['liquidity']),i+7))
            self.add_log(r,rec.USDC,[capital_origin.TRANSFER,topic(MANAGER),topic(inventory.POOL_MANAGER)],encoded(debit))
            self.add_log(r,MANAGER,['0x'+oc.digest(b'Allocated(uint256)')],encoded(1))
            self.record(i,r,m,data,debit)
            self.rows[-1]=(*self.rows[-1][:5],int(self.head(h)['timestamp'],16),42012,1)

    def head(self,h):
        head=self.chain.head(h)
        if h in (200,300) and len(self.positions)>(h-200)//100:
            head['timestamp']=hex(self.positions[(h-200)//100]['opened_at'])
        return head

    def position_rows(self,h): return deepcopy(self.positions[:int(h>=200)+int(h>=300)])

    def __call__(self,method,args):
        if method=='eth_call' and args[0]['data'][:10]=='0x'+oc.digest(b'extsload(bytes32)')[:8]:
            slot=int(args[0]['data'][10:],16)
            parts=self.chain.parts if hasattr(self.chain,'parts') else [self.chain]
            for row,p in zip(self.positions,parts):
                if slot==int(oc.digest(bytes.fromhex(row['pool_id'][2:])+(6).to_bytes(32,'big')),16):
                    return encoded(p.sqrt+(p.tick%2**24)*2**160+500*2**208)
        return super().__call__(method,args)


def install(chain,db,test):
    history=History(chain);n=len(history.rows)
    chain.source_history=history;chain.history_n=n;test.history_n=n
    test.addCleanup(__import__('unittest.mock',fromlist=['patch']).patch.stopall)
    from unittest.mock import patch
    patch.object(capital_origin,'FUNDING_BLOCK',100).start()
    for row,text in history.intents:
        db.execute("INSERT INTO controller_intents(digest,payload,stage,created) VALUES(?,?,'settled',0)",(row,text))
    for row in history.rows:
        db.execute('INSERT INTO orders(digest,nonce,ceiling,price,principal,confirmed,paid,success) VALUES(?,?,?,?,?,?,?,?)',row)
    db.commit()
    original=chain.__class__
    chain.archive_receipts={};chain.archive_txs={};chain.snapshots=[]
    class WithHistory(original):
        def __call__(self,method,args):
            hist=self.source_history
            if method=='eth_getBlockByNumber' and args[0] in ('0xc8','0x12c'):
                return hist.head(int(args[0],16))
            if method=='eth_getTransactionCount': return hex(self.history_n+len(self.archive_receipts)+int(self.receipt is not None))
            if method in ('eth_getTransactionReceipt','eth_getTransactionByHash') and args[0] in hist.receipts:
                return hist(method,args)
            if method=='eth_getTransactionReceipt' and args[0] in self.archive_receipts:
                return deepcopy(self.archive_receipts[args[0]])
            if method=='eth_getTransactionByHash' and args[0] in self.archive_txs:
                return deepcopy(self.archive_txs[args[0]])
            if method=='eth_getTransactionByHash':
                tx=super().__call__(method,args)
                if tx:tx['nonce']=hex(self.signed['nonce'])
                return tx
            if method=='eth_getLogs':
                query=args[0]; logs=[]
                receipts=list(hist.receipts.values())+list(self.archive_receipts.values())+([self.receipt] if self.receipt is not None else [])
                for receipt in receipts:
                    if not int(query['fromBlock'],16)<=int(receipt['blockNumber'],16)<=int(query['toBlock'],16):continue
                    for log in receipt['logs']:
                        if log['address']==query['address'] and all(t is None or t==log['topics'][i] for i,t in enumerate(query.get('topics',[]))):logs.append(deepcopy(log))
                return logs
            if method in ('eth_call','eth_getBalance','eth_getCode'):
                pin=args[-1]
                h=int(pin['blockHash'],16) if isinstance(pin,dict) else self.safe_number if pin=='safe' else self.current if pin=='latest' else int(pin,16)
                if h<=300:
                    return hist(method,[*args[:-1],hex(h)])
                if self.snapshots and h<self.action_base:
                    available=[s for s in self.snapshots if s['block']<=h]
                    snapshot=available[-1] if available else self.snapshots[0]
                    current=save(self)
                    receipt=self.receipt
                    try:
                        restore(self,snapshot);self.receipt=None
                        return super().__call__(method,args)
                    finally:
                        restore(self,current);self.receipt=receipt
            return super().__call__(method,args)
    chain.__class__=WithHistory
    inv=inventory.collect(MANAGER,rpc=chain);value=valuation.collect(MANAGER,rpc=chain)
    service_capital.enroll(db,MANAGER,OPERATOR,inv,value,confirmed_usd='50',
                          origin=capital_origin.JournalSource(capital_origin.db_path(db),rpc=chain))
    chain.snapshots.append(save(chain))
    return n


def save(chain):
    parts=chain.parts if hasattr(chain,'parts') else [chain]
    return {'block':chain.current,'parts':deepcopy([(p.position,p.sqrt,p.tick) for p in parts]),
            'free':chain.free.copy(),'order':deepcopy(getattr(chain,'order',None))}


def restore(chain,snapshot):
    parts=chain.parts if hasattr(chain,'parts') else [chain]
    for p,(position,sqrt,tick) in zip(parts,snapshot['parts']):
        p.position,p.sqrt,p.tick=deepcopy(position),sqrt,tick
    chain.free=snapshot['free'].copy()
    if snapshot['order'] is not None:chain.order=snapshot['order'][:]


def advance(chain):
    chain.archive_receipts[chain.receipt['transactionHash']]=deepcopy(chain.receipt)
    chain.archive_txs[chain.receipt['transactionHash']]=chain('eth_getTransactionByHash',[chain.receipt['transactionHash']])
    chain.snapshots.append(save(chain))
    chain.receipt=None;chain.visible=False
    chain.action_base+=2000;chain.current=chain.safe_number=chain.action_base
    chain.pre_free=chain.free.copy()
    if hasattr(chain,'parts'):
        chain.initial=deepcopy([(p.position,p.sqrt,p.tick) for p in chain.parts])
    else:
        chain.pre_position=chain.position[:];chain.pre_sqrt=chain.sqrt;chain.pre_tick=chain.tick
    chain.raw=b'\x02synthetic-no-signature-'+str(chain.action_base).encode()
    chain.digest=oc.digest(chain.raw)
