from contextlib import closing
from copy import deepcopy
from decimal import Decimal as D
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import capital_origin
import controller
import decision
import depth
import entry
import inventory
import limits
import oracle_check as oc
import recenter_swap
import reconciliation as rec
import service_capital
import service_history
import service_mandate
import service_provider as sp
import source_fixture
import topup
import topup_settlement as ts
import valuation
from test_dual497 import DualChain
from test_mandate import trusted_report
from test_service_provider import HELPER_CODE,MANAGER,OPERATOR,encoded


class TopupChain(DualChain):
    def __init__(self):
        super().__init__()
        for p in self.parts:
            p.position[5:7]=[p.low,p.high+60]
            p.position[7]//=4
            p.protocol_fee_bps=1000
            p.growth_per_block=(2**128*2000)//(p.position[7]*1800)
        self.initial=deepcopy([(p.position,p.sqrt,p.tick) for p in self.parts])
        self.carry=(111,700)
        self.inclusion_carry=None
        self.inclusion_price=False
        self.offreference=False
        self.validation_calls=0
        self.simulation_count=0
        self.last_simulation=None
        self.gas=50000

    def view(self,call,pin,position,free):
        if call['to']==entry.shadow.ORACLE and call['data'].startswith(sp.data(entry.shadow.CHECK)[:10]):
            if self.offreference:raise ValueError('TOPUP_POSITION_OFF_REFERENCE')
            return encoded(1)
        if topup.is_call(call['data']):return '0x'
        return super().view(call,pin,position,free)

    def allocated(self,data,*,carry=None,price=False):
        w=[int(data[i:i+64],16) for i in range(10,len(data),64)][2:]
        i=self.salts.index(w[1]);part=self.parts[i]
        positions=deepcopy([p.position for p in self.parts]);free=self.free.copy()
        old=positions[i][:];pair=[oc.as_address(n) for n in old[:2]]
        sqrt=part.sqrt
        direction=bool(w[4]);amount=w[5]
        if price:sqrt=sqrt*(999999 if direction else 1000001)//1000000
        # This is a fixed-fee hookless exact-input swap, followed by a positive modify.
        output=(amount*sqrt**2//2**192 if direction else amount*2**192//sqrt**2)*999500//1000000
        sqrt+=-1 if direction else 1
        tick=part.tick
        while sqrt<valuation.sqrt_at_tick(tick):tick-=1
        while sqrt>=valuation.sqrt_at_tick(tick+1):tick+=1
        lo,hi=old[5:7]
        added=entry._liquidity(w[8:10],lo,hi,sqrt)
        assert added>=w[10]
        minted=decision._amounts(added,lo,hi,sqrt)
        positions[i][7]+=added
        gross=self.carry if carry is None else carry
        fees=[n-(n*1000+9999)//10000 for n in gross]
        for k,a in enumerate(pair):free[a]+=fees[k]+(-amount if a==rec.USDC else output)-minted[k]
        account=encoded(int(MANAGER,16));poolaccount=encoded(int(inventory.POOL_MANAGER,16))
        pid='0x'+oc.digest(depth.abi(*old[:5]));salt=encoded(w[1])
        logs=[]
        def log(address,topics,data):
            logs.append(dict(address=address,topics=topics,data=data,logIndex=hex(len(logs))))
        log(inventory.POOL_MANAGER,[recenter_swap.SWAP,pid,account],
            encoded(*((-amount,output) if direction else (output,-amount)),sqrt,10**18,tick,500))
        log(inventory.POOL_MANAGER,[ts.MODIFY,pid,account],encoded(lo,hi,added,w[1]))
        for a,n in zip(pair,gross):
            cut=(n*1000+9999)//10000
            if cut:log(MANAGER,[ts.CUT,encoded(int(a,16))],encoded(cut))
        if any(gross):log(MANAGER,[ts.FEES,salt],encoded(*gross))
        for a in pair:
            delta=free[a]-self.free[a]
            if a!=oc.ZERO and delta:
                log(a,[ts.TRANSFER,*([poolaccount,account] if delta>0 else [account,poolaccount])],encoded(abs(delta)))
        native=free[oc.ZERO]-self.free[oc.ZERO]
        if native:
            assert native>0
            log(MANAGER,['0x'+oc.digest(b'EtherReceived(uint256,uint256,address)'),encoded(free[oc.ZERO]),encoded(native),poolaccount],'0x')
        log(MANAGER,[ts.ALLOCATED],encoded(1))
        if native:
            log(MANAGER,['0x'+oc.digest(b'EtherBalanceChanged(uint256,uint256,uint256,address)'),encoded(self.free[oc.ZERO]),encoded(free[oc.ZERO]),encoded(0)],encoded(int(OPERATOR,16)))
        return i,positions,free,logs,sqrt,tick

    def simulate(self,params):
        payload,pin=params;calls=payload['blockStateCalls'][0]['calls'];data=calls[0]['data']
        if not topup.is_call(data):return super().simulate(params)
        self.simulation_count+=1
        i,positions,free,logs,sqrt,tick=self.allocated(data)
        outcomes=[dict(status='0x1',gasUsed=hex(self.gas),returnData='0x',logs=logs)]
        part=self.parts[i];original=part.sqrt,part.tick
        try:
            self.sim_positions=positions;self.sim_order=self.order
            part.sqrt,part.tick=sqrt,tick
            for call in calls[1:]:outcomes.append(dict(status='0x1',gasUsed='0x1000',
                returnData=self.view(call,pin,positions[i],free),logs=[]))
        finally:self.sim_positions=self.sim_order=None;part.sqrt,part.tick=original
        result=[dict(parentHash=self.head()['hash'],number=hex(self.current+1),
            timestamp=hex(int(self.head()['timestamp'],16)+1),calls=outcomes)]
        self.last_simulation=deepcopy(result)
        return result

    def mine(self):
        i,positions,free,logs,sqrt,tick=self.allocated(self.signed['data'],carry=self.inclusion_carry,price=self.inclusion_price)
        self.selected=i;self.free=free
        for p,row in zip(self.parts,positions):p.position=row
        self.parts[i].sqrt,self.parts[i].tick=sqrt,tick
        self.current=self.safe_number=self.action_base+2
        head=self.head()
        self.receipt=dict(transactionHash='0x'+self.digest,blockHash=head['hash'],blockNumber=head['number'],
            transactionIndex='0x0',**{'from':OPERATOR,'to':MANAGER},type='0x2',status='0x1',
            gasUsed=hex(self.gas),effectiveGasPrice='0x2',l1Fee='0x7',operatorFeeScalar='0x0',operatorFeeConstant=hex(100),logs=[])
        for log in logs:
            self.receipt['logs'].append(dict(log,removed=False,**{k:self.receipt[k] for k in
                ('transactionHash','blockHash','blockNumber','transactionIndex')}))


class FinanceJourney(unittest.TestCase):
    def setUp(self):
        import test_signer as synthetic
        import live_runner, ai_client
        self.addCleanup(patch.stopall)
        synthetic.SignerTests.setUpClass()
        self.keys = synthetic.SignerTests()
        self.operator = self.keys.fixture['address'].lower()
        # Only synthetic external identities change. Runtime validators and all
        # planning/admission/reconciliation functions remain unmodified.
        for name,module in list(sys.modules.items()):
            if (name.startswith('test_') or name in ('source_fixture','capped_fixture')) and hasattr(module,'OPERATOR'):
                p=patch.object(module,'OPERATOR',self.operator); p.start(); self.addCleanup(p.stop)
        self.addCleanup(self.keys.fixture.clear)
        self.tmp=TemporaryDirectory(dir=os.environ['TMPDIR']);self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/'synthetic.sqlite';limits.initialize(self.path)
        self.addCleanup(patch.stopall)
        patch.object(sp,'MULTICALL_CODE_HASH',oc.digest(bytes.fromhex(HELPER_CODE[2:]))).start()
        self.chain=TopupChain();c=self.chain
        with closing(limits.connect(self.path)) as db:
            controller._schema(db,MANAGER,OPERATOR)
            for n in (9940,9970):
                c.current=c.safe_number=n
                service_history.observe(db,MANAGER,OPERATOR,rpc=c,now=int(c.head()['timestamp'],16))
            c.current=c.safe_number=10000
            source_fixture.install(c,db,self)
        self.provider=sp.ServiceProvider(MANAGER,OPERATOR,rpc=c,clock=lambda:int(c.head()['timestamp'],16))
        self.addCleanup(self.provider.close)
        self.check_refusals=[]
        raw_check=service_mandate.check_factory(rpc=c,risk_report_provider=trusted_report,service_evidence=self.provider)
        def checked(candidate,**kwargs):
            try:return raw_check(candidate,**kwargs)
            except Exception as exc:
                self.check_refusals.append((candidate['action'],type(exc).__name__,str(exc)))
                raise
        self.check=checked
        self.pair='ETH/USDC';self.offered=[];self.signed_policies=[]
        self.clock_offset=0;self.on_validation=None
        self.advisor_calls=0
        self.wires=[]
        test=self
        class Advisor:
            def prepare(self,prompt):
                import ai_client
                result=live_runner.prepare_advise(prompt)
                test.wires.append(result)
                return result
            def __call__(self,prompt):
                from test_choice_transport import decode_rows
                _,text=self.prepare(prompt);wire=json.loads(text)
                rows=decode_rows(wire)
                test.advisor_calls+=1
                test.offered=deepcopy(rows)
                index=next(i for i,row in enumerate(rows) if row['action']=='TOPUP' and row['pair']==test.pair)
                reply=json.dumps({'nonce':wire['nonce'],'choice':wire['menu'][index],'reason':'ECONOMICS_OK'})
                system,wiretext=live_runner.prepare_advise(prompt)
                def http(_,body):
                    test.assertTrue(json.loads(body)['messages'][1]['content']==text==wiretext)
                    return json.dumps({'model':ai_client.MODEL,'choices':[{'finish_reason':'stop','message':{'content':reply}}]}).encode()
                with patch.object(ai_client.DeepSeek,'_request',http):
                    return ai_client.DeepSeek('offline-synthetic')(text,system=system)
        self.advisor=Advisor()
        import events
        stamp=events.utcnow().isoformat()
        rss=('<rss><channel><lastBuildDate>'+stamp+'</lastBuildDate><item><pubDate>'+stamp+
             '</pubDate><title>Synthetic documentation publication</title><link>https://blog.ethereum.org/synthetic-offline-only</link></item></channel></rss>').encode()
        patch('events.fetch_public',return_value=rss).start()
        def watch(fn):
            def call(*args,**kw):
                answer=fn(*args,**kw)
                c.validation_calls+=1
                return answer
            return call
        for name in ('validate_signing_policy','validate_signed_transaction'):
            patch.object(controller.signer,name,watch(getattr(controller.signer,name))).start()
        self.origin_before=self.capital()['origin']

    def capital(self):
        with closing(limits.connect(self.path)) as db:return json.loads(db.execute('SELECT payload FROM service_capital').fetchone()[0])

    def rows(self,sql):
        with closing(limits.connect(self.path)) as db:return db.execute(sql).fetchall()

    def run_cycle(self,recovery=False):
        c=self.chain
        def denied(*a,**k):self.fail('recovery attempted signing, model, or send')
        def sign(tx,**policy):
            self.signed_policies.append(deepcopy(policy))
            result=self.fd(c,tx,**policy)
            c.current=c.action_base+1
            return result
        return controller.run(self.path,MANAGER,OPERATOR,risk_check=denied,
            sign=denied if recovery else sign,post=denied if recovery else c.post,rpc=c,
            clock=lambda:int(c.head()['timestamp'],16)+self.clock_offset,service_check=self.check,service_evidence=self.provider,
            advisor=denied if recovery else self.advisor,risk_source=SimpleNamespace(report=trusted_report(manager=MANAGER,operator=OPERATOR,
                block_hash=c.head()['hash'],assets=('ETH','USDC','cbBTC'),now=int(c.head()['timestamp'],16))))

    def journey(self,pair,*,growth=False,price=False):
        self.pair=pair;c=self.chain
        if growth:c.inclusion_carry=(911,2700)
        c.inclusion_price=price
        original=deepcopy(c.parts[1 if pair=='ETH/USDC' else 0].position)
        result=self.run_cycle()
        self.assertEqual(result['status'],'PENDING',(result,[(o['action'],o.get('reason')) for o in self.offered],self.provider.reason_codes,self.check_refusals))
        self.assertEqual((c.signs,c.posts),(1,1))
        self.assertGreaterEqual(c.validation_calls,4)
        self.assertIn('topup',self.signed_policies[0])
        self.assertEqual(self.run_cycle(recovery=True)['status'],'PENDING')
        c.visible=True
        result=self.run_cycle(recovery=True)
        self.assertEqual(result['status'],'SETTLED',result)
        data=self.capital();actual=data['origin']['transitions'][-1]['actual_service']
        self.assertEqual(data['origin']['controlled_usdc_raw'],self.origin_before['controlled_usdc_raw']-actual['gross_usdc_debit_raw'])
        basis=deepcopy(self.origin_before['principal_basis_raw']);basis[actual['salt']]+=actual['minted_usdc_raw']
        self.assertEqual(data['origin']['principal_basis_raw'],basis)
        self.assertEqual(data['origin']['confirmed_returns'],self.origin_before['confirmed_returns'])
        self.assertEqual(c.parts[1 if pair=='ETH/USDC' else 0].position,original)
        saved=self.rows('SELECT payload FROM controller_intents WHERE created>0')[0][0]
        self.assertEqual(json.loads(saved)['actual_service'],actual)
        self.assertEqual((c.signs,c.posts),(1,1))
        return actual

    def test_eth_topup_timeout_and_reopen(self):self.journey('ETH/USDC')
    def test_btc_topup_timeout_and_reopen(self):self.journey('USDC/cbBTC')
    def test_eth_incumbent_fee_growth_not_new_capital(self):self.journey('ETH/USDC',growth=True)
    def test_btc_incumbent_fee_growth_not_new_capital(self):self.journey('USDC/cbBTC',growth=True)
    def test_eth_inclusion_price_is_reconstructed(self):self.journey('ETH/USDC',price=True)
    def test_btc_inclusion_price_is_reconstructed(self):self.journey('USDC/cbBTC',price=True)

    def fd(self,c,tx,**policy):
        import live_runner
        c.signs += 1
        self.assertEqual(self.rows("SELECT stage FROM controller_intents WHERE created>0"), [('signing',)])
        self.assertEqual(self.rows('SELECT count(*) FROM orders'), [(2,)])
        self.assertEqual(policy['operation'],'allocate')
        self.tx,self.policy=deepcopy(tx),deepcopy(policy)
        c.signed=deepcopy(tx)
        folder=Path(self.tmp.name)/'synthetic-material'
        folder.mkdir(mode=0o700)
        # Empty public placeholders exercise real private-file/no-follow/closure
        # checks. Substitute only secret acquisition with anonymous pipes; no
        # key bytes touch disk, and no crypto/admission/verifier is replaced.
        for name in ('operator.pem','unlock'):(folder/name).touch(mode=0o600)
        factory=controller.verified_signer
        incoming=[]
        def material(k,p):
            incoming.extend((k,p))
            self.assertNotEqual(k,p)
            self.assertTrue(all(os.fstat(fd).st_size==0 for fd in (k,p)))
            def sign(actual,**approved):
                with self.keys.fds() as (key,phrase):
                    return factory(key,phrase)(actual,**approved)
            return sign
        lazy=live_runner.lazy_signer(folder,MANAGER,self.operator)
        with patch.object(controller,'verified_signer',side_effect=material):
            result=lazy(tx,**policy)
        self.assertEqual(len(incoming),2)
        for fd in incoming:
            with self.assertRaises(OSError):os.fstat(fd)
        with self.assertRaises(ValueError):lazy(tx,**policy)
        self.raw=result['raw_transaction']
        self.assertTrue(result['sender']==self.operator)
        c.raw=bytes.fromhex(self.raw[2:]);c.digest=oc.digest(c.raw)
        return result
