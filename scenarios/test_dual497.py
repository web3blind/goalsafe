"""Two concurrent LPs, native controller, actual compact wire, synthetic RPC only."""
import json
import sqlite3
from contextlib import closing
from copy import deepcopy
from decimal import Decimal as D
from types import SimpleNamespace
from unittest.mock import patch

import capped_fixture as f
import capped_recenter as cr
import controller
import decision
import entry
import inventory
import limits
import oracle_check as oc
import reconciliation as rec
import service_capital as capital
import service_history
import service_mandate as sm
import service_provider as sp
import valuation
from test_admit497 import AdmissionTests, Chain
from test_mandate import trusted_report
from test_planning_menu import WireOnly
from test_service_provider import MANAGER, NOW, OPERATOR, depth_signature, encoded


class DualChain(Chain):
    """Result-only public ABI: two pools, one shared wallet and atomic single move."""
    def __init__(self):
        super().__init__(False)
        self.parts = [Chain(False), Chain(True)]
        self.parts[1].position[7] = self.parts[1].position[7]*6//5
        self.salts = [7, 8]
        self.order = [0, 1]
        self.free[rec.USDC] = 20_000_000
        self.initial = deepcopy([(p.position,p.sqrt,p.tick) for p in self.parts])
        self.pre_free = self.free.copy()
        self.selected = None
        self.sim_order = None
        self.sim_positions = None
        self.storage = {}
        for i,p in enumerate(self.parts):
            slot=int(oc.digest(entry.depth.abi(*p.position[:5])),16)
            slot=int(oc.digest(entry.depth.abi(slot,6)),16)
            for k in range(8): self.storage[slot+k]=i
            for t in (p.low-60,p.low,p.high+60):
                self.storage[int(oc.digest(entry.depth.abi(t%2**256,slot+4)),16)]=i
            for word in range(((p.low-60)//60)>>8, (((p.high+60)//60)>>8)+1):
                self.storage[int(oc.digest(entry.depth.abi(word%2**256,slot+5)),16)]=i

    def __call__(self, method, params):
        if method=='eth_getLogs': return []
        if method in ('eth_call','eth_getBalance') and self.receipt is not None:
            pin=params[-1]
            n=int(pin['blockHash'],16) if isinstance(pin,dict) else self.safe_number if pin=='safe' else self.current if pin=='latest' else int(pin,16)
            if n<self.action_base+2:
                current=deepcopy([(p.position,p.sqrt,p.tick) for p in self.parts])
                free,order=self.free,self.order
                try:
                    for p,(position,sqrt,tick) in zip(self.parts,self.initial):
                        p.position,p.sqrt,p.tick=deepcopy(position),sqrt,tick
                    self.free,self.order=self.pre_free,[0,1]
                    return super().__call__(method,params)
                finally:
                    for p,(position,sqrt,tick) in zip(self.parts,current): p.position,p.sqrt,p.tick=position,sqrt,tick
                    self.free,self.order=free,order
        return super().__call__(method,params)

    def view(self,call,pin,position,free):
        selector=call['data'][:10]
        args=[int(call['data'][i:i+64],16) for i in range(10,len(call['data']),64)]
        if selector in (sp.data('poolCount()')[:10],sp.data('openPositionCount()')[:10]): return encoded(2)
        if selector==sp.data('pools(uint256)')[:10]: return encoded(*self.parts[args[0]].position[:5])
        if selector==sp.data('openSalts(uint256)')[:10]: return encoded(self.salts[(self.sim_order or self.order)[args[0]]])
        if selector==sp.data('positionOf(bytes32)')[:10]:
            i=self.salts.index(args[0]); return encoded(*(self.sim_positions[i] if self.sim_positions else self.parts[i].position))
        i=0
        if selector in (sp.data('extsload(bytes32)')[:10],sp.data('extsload(bytes32,uint256)')[:10]): i=self.storage[args[0]]
        elif selector==sp.data(depth_signature())[:10]: i=next(i for i,p in enumerate(self.parts) if p.position[:5]==args[1:6])
        else: return super().view(call,pin,position,free)
        part=self.parts[i]
        part.current=self.current; part.safe_number=self.safe_number
        return part.view(call,pin,part.position,free)

    def simulate(self,params):
        payload,pin=params
        calls=payload['blockStateCalls'][0]['calls']; data=calls[0]['data']
        words=[int(data[i:i+64],16) for i in range(10,len(data),64)]
        i=self.salts.index(words[0]); part=self.parts[i]
        positions=deepcopy([p.position for p in self.parts]); free=self.free.copy()
        old=positions[i][:]; logs=[]
        moved=cr.is_call(data)
        sqrt,tick=part.sqrt,part.tick
        if moved:
            assert words[0]==words[3] and words[1]==old[7]
            assert words[2]==int(oc.digest(entry.depth.abi(*old[:5])),16)
            direction,amount=bool(words[6]),words[7]
            output=(amount*sqrt**2//2**192 if direction else amount*2**192//sqrt**2)*999500//1000000
            sqrt+=-1 if direction else 1
            tick-=int(sqrt<valuation.sqrt_at_tick(tick))
            new=positions[i]
            new[5:7]=[inventory.narrow_signed(n,24) for n in words[4:6]]
            released=valuation.principal_amounts(old[7],*old[5:7],part.sqrt)
            pair=[oc.as_address(n) for n in old[:2]]
            for j,a in enumerate(pair): free[a]+=released[j]+(-amount if a==rec.USDC else output)
            new[7]=entry._liquidity([min(free[a],words[10+j]) for j,a in enumerate(pair)],*new[5:7],sqrt)
            assert new[7]>=words[12]
            new[8]=int(self.head()['timestamp'],16)+1
            minted=decision._amounts(new[7],*new[5:7],sqrt)
            for a,n in zip(pair,minted): free[a]-=n
            logs=[{'address':inventory.POOL_MANAGER,'topics':[f.rs.SWAP,'0x'+oc.digest(entry.depth.abi(*old[:5])),encoded(int(MANAGER,16))],'data':encoded(*((-amount,output) if direction else (output,-amount)),sqrt,10**18,tick,500)}]
        else: assert data==sp.data('claimFees(bytes32)',self.salts[i])
        outcomes=[{'status':'0x1','gasUsed':hex(self.gas),'returnData':'0x','logs':logs}]
        prior_sqrt,prior_tick=part.sqrt,part.tick
        try:
            self.sim_positions=positions
            self.sim_order=[j for j in self.order if j!=i]+[i] if moved else self.order
            part.sqrt,part.tick=sqrt,tick
            for call in calls[1:]: outcomes.append({'status':'0x1','gasUsed':'0x1000','returnData':self.view(call,pin,positions[i],free),'logs':[]})
        finally:
            self.sim_positions=self.sim_order=None
            part.sqrt,part.tick=prior_sqrt,prior_tick
        block={'parentHash':self.head()['hash'],'number':hex(self.current+1),'timestamp':hex(int(self.head()['timestamp'],16)+1),'calls':outcomes}
        if self.mutate:
            self.mutate(block, moved)
        return [block]

    def mine(self):
        salt=int(self.signed['data'][10:74],16); i=self.salts.index(salt); p=self.parts[i]
        self.selected=i
        self.position,self.sqrt,self.tick=p.position,p.sqrt,p.tick
        self.pre_position,self.pre_sqrt,self.pre_tick=deepcopy(p.position),p.sqrt,p.tick
        super().mine()
        p.position,p.sqrt,p.tick=self.position,self.sqrt,self.tick
        self.order=[j for j in self.order if j!=i]+[i]
        for log in self.receipt['logs']:
            if log['topics'][0]=='0x'+oc.digest(b'ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)'):
                log['data']=log['data'][:-64]+format(salt,'064x')


class DualTests(AdmissionTests):
    # Inherited safety tests are deliberately retained alongside joint journeys.
    def install_dual(self):
        c=DualChain()
        with closing(limits.connect(self.path)) as db:
            controller._schema(db,MANAGER,OPERATOR)
            for n in (9940,9970):
                c.current=c.safe_number=n
                service_history.observe(db,MANAGER,OPERATOR,rpc=c,now=int(c.head()['timestamp'],16))
            c.current=c.safe_number=10000
            inv=inventory.collect(MANAGER,rpc=c); value=valuation.collect(MANAGER,rpc=c)
            self.assertEqual(len(inv['positions']),2)
            self.old=deepcopy(value['positions'])
            import source_fixture
            source_fixture.install(c,db,self)
        self.provider=sp.ServiceProvider(MANAGER,OPERATOR,rpc=c,clock=lambda:int(c.head()['timestamp'],16))
        self.addCleanup(self.provider.close)
        self.check=sm.check_factory(rpc=c,risk_report_provider=trusted_report,service_evidence=self.provider)
        return c

    def journey(self,pair,direction, recovery_fault=None):
        c=self.install_dual()
        old=next(D(p['principal_usd']) for p in self.old if '/'.join(p['symbols'])==pair)
        advisor=WireOnly(pair,direction,old)
        report=trusted_report(manager=MANAGER,operator=OPERATOR,block_hash=c.head()['hash'],assets=('ETH','USDC','cbBTC'),now=NOW)
        import events
        stamp=events.utcnow().isoformat()
        rss=('<rss><channel><lastBuildDate>'+stamp+'</lastBuildDate><item><pubDate>'+stamp+'</pubDate><title>Synthetic documentation publication</title><link>https://blog.ethereum.org/synthetic-offline-only</link></item></channel></rss>').encode()
        with patch.object(controller,'_require_signer_support'), patch.object(controller.signer,'validate_signed_transaction',side_effect=c.validate),patch('events.fetch_public',return_value=rss):
            result=controller.run(self.path,MANAGER,OPERATOR,risk_check=lambda *a,**k:None,sign=c.sign,post=c.post,rpc=c,clock=lambda:int(c.head()['timestamp'],16),service_check=self.check,service_evidence=self.provider,advisor=advisor,risk_source=SimpleNamespace(report=report))
        self.assertEqual(result['status'],'PENDING',(result,self.rows('SELECT features FROM ai_decisions')))
        self.assertEqual((c.signs,c.posts,advisor.calls),(1,1,1))
        self.assertEqual(c.selected,int(pair=='USDC/cbBTC'))
        self.assertEqual(self.cycle(c)['status'],'PENDING')
        # A separate real SQLite writer forces the stock connection's busy
        # timeout, not a mocked exception. Release and reopen retain the intent.
        with closing(sqlite3.connect(self.path)) as blocker:
            blocker.execute('BEGIN EXCLUSIVE')
            blocked=self.cycle(c)
            self.assertEqual(blocked.get('check_failed'),'journal',blocked)
            self.assertEqual((c.signs,c.posts),(1,1))
            blocker.rollback()
        self.assertEqual(self.cycle(c)['status'],'PENDING')
        c.visible=True
        if recovery_fault:
            logs=deepcopy(c.receipt['logs'])
            selected=c.parts[c.selected].position
            opened=selected[8]
            sibling=c.parts[1-c.selected].position
            liquidity=sibling[7]
            if recovery_fault=='events': c.receipt['logs']=[]
            elif recovery_fault=='opened_at': selected[8]+=1
            elif recovery_fault=='sibling': sibling[7]+=1
            self.assertEqual(self.cycle(c)['status'],'PENDING')
            self.assertEqual(self.rows('SELECT confirmed FROM orders WHERE nonce>=2'),[(None,)])
            self.assertEqual((c.signs,c.posts),(1,1))
            c.receipt['logs']=logs
            # Historical reads restore fresh lists; do not mutate a stale list
            # reference captured before the actual reopened recovery cycle.
            c.parts[c.selected].position[8]=opened
            c.parts[1-c.selected].position[7]=liquidity
        result=self.cycle(c)
        self.assertEqual(result['status'],'SETTLED',result)
        payload=json.loads(self.rows('SELECT payload FROM controller_intents WHERE created>0')[0][0])
        self.assertEqual(payload['mandate']['service_refresh']['block'],hex(10001))
        self.assertEqual(self.rows('SELECT stage FROM controller_intents WHERE created>0'),[('settled',)])
        self.assertEqual(self.rows('SELECT count(*) FROM orders'),[(3,)])
        self.assertEqual(self.cycle(c)['reason'],'action_cooldown')
        self.assertEqual((c.signs,c.posts),(1,1))
        after=valuation.collect(MANAGER,rpc=c)
        target=next(p for p in after['positions'] if p['salt']==self.old[c.selected]['salt'])
        self.assertEqual(D(target['principal_usd'])<old,direction=='decrease')
        sibling=1-c.selected
        self.assertEqual(c.parts[sibling].position,c.initial[sibling][0])
        print('DUAL_NATIVE_WIRE',pair,direction,'minted',target['principal_usd'],'bytes',sum(len(t.encode()) for t in advisor.wires[0]))
