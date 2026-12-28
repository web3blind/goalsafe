"""One combined controller/AI/wire/real-FD-signing/settlement/Capital journey.
Only public chain/provider results and model HTTP replies are controlled. All
planning, admission, signing policy/crypto, dispatch and recovery are stock.
"""
import hashlib
import json
from contextlib import closing
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import ai_choice
import ai_client
import controller
import events
import limits
import live_runner
import service_capital
from test_actual_settlement497 import ActualSettlementTests
import test_bounded_signing497 as signing
from test_choice_transport import decode_rows
from test_mandate import trusted_report
import test_service_provider as fixtures

ROOT=Path(__file__).resolve().parent.parent


class TransportAdvisor:
    def __init__(self, case, pair, direction, old):
        self.case,self.pair,self.direction,self.old=case,pair,direction,old
        self.prepared=[];self.sent=[];self.selected=None;self.calls=0

    def prepare(self,prompt):
        result=live_runner.prepare_advise(prompt)
        self.prepared.append(result)
        return result

    def __call__(self,prompt):
        system,text=live_runner.prepare_advise(prompt)
        wire=json.loads(text);rows=decode_rows(wire)
        index=next(i for i,row in enumerate(rows) if row['pair']==self.pair and row['action']=='RECENTER'
                   and (Decimal(str(row.get('mintMax$',row['target$'])))<self.old)==(self.direction=='decrease'))
        self.case.assertTrue(all(row['unsignedOnly']==0 for row in rows))
        self.case.assertTrue(all('mintCapsRaw' in row for row in rows))
        self.case.assertLessEqual(len(system.encode())+len(text.encode()),1600)
        self.case.assertIn('recheck',system)
        self.case.assertNotIn('!exec',system)
        self.case.assertEqual(self.prepared[-1],(system,text))
        self.selected=wire.get('replyIndex',list(range(wire['N'])))[index]
        reply={'nonce':wire['nonce'],'index':self.selected,'choice':'RECENTER','reason':'ECONOMICS_OK'}
        def controlled_http(_provider,body):
            body=json.loads(body)
            self.case.assertEqual(body['messages'],[{'role':'system','content':system},{'role':'user','content':text}])
            self.sent.append({'wire_sha256':hashlib.sha256((system+text).encode()).hexdigest(),
                              'bytes':len(system.encode())+len(text.encode()),'rows':len(rows),
                              'selected_index':self.selected,'scope':'native_candidate_recheck'})
            return json.dumps({'model':ai_client.MODEL,'choices':[{'finish_reason':'stop','message':{'content':json.dumps(reply)}}]}).encode()
        self.calls+=1
        with patch.object(ai_client.DeepSeek,'_request',controlled_http):
            return ai_client.DeepSeek('offline-synthetic')(text,system=system)


class End497(ActualSettlementTests):
    def setUp(self):
        super().setUp()
        for module in (controller,ai_choice,ai_client,service_capital):
            self.assertEqual(Path(module.__file__).resolve().parent,ROOT)
        self.trace=[]

    def run_selected(self,c,sign,post,pair='ETH/USDC',direction='decrease'):
        old=next(Decimal(p['principal_usd']) for p in self.old if '/'.join(p['symbols'])==pair)
        advisor=TransportAdvisor(self,pair,direction,old)
        report=trusted_report(manager=fixtures.MANAGER,operator=self.operator,block_hash=c.head()['hash'],
                              assets=('ETH','USDC','cbBTC'),now=fixtures.NOW)
        stamp=events.utcnow().isoformat()
        rss=('<rss><channel><lastBuildDate>'+stamp+'</lastBuildDate><item><pubDate>'+stamp+
             '</pubDate><title>Synthetic publication</title><link>https://blog.ethereum.org/synthetic-offline-only</link></item></channel></rss>').encode()
        with patch('events.fetch_public',return_value=rss):
            result=controller.run(self.path,fixtures.MANAGER,self.operator,risk_check=lambda *a,**k:None,
                sign=sign,post=post,rpc=c,clock=lambda:int(c.head()['timestamp'],16),
                service_check=self.check,service_evidence=self.provider,advisor=advisor,
                risk_source=SimpleNamespace(report=report))
        self.assertEqual(advisor.calls,1,result)
        self.assertEqual(len(advisor.sent),1)
        self.assertEqual(len(advisor.prepared),1)
        saved,allowed=self.rows('SELECT features,allowed FROM ai_decisions ORDER BY id DESC LIMIT 1')[0]
        self.assertEqual(allowed,1)
        self.assertEqual(json.loads(saved)['selected_index'],advisor.selected)
        self.trace.append(dict(pair=pair,direction=direction,**advisor.sent[0]))
        return result

    def scenario(self,pair,kind,fault=None):
        c,payload=super().scenario(pair,kind,fault)
        state=json.loads(self.rows('SELECT payload FROM service_capital')[0][0])
        self.assertEqual(self.rows('SELECT count(*) FROM orders'),[(3,)])
        self.assertEqual(self.rows("SELECT count(*) FROM controller_intents WHERE created>0 AND stage='settled'"),[(1,)])
        self.assertEqual(len(state['origin']['confirmed_returns']),1)
        logs=c.receipt['logs']
        self.assertEqual([int(log['logIndex'],16) for log in logs],list(range(len(logs))))
        topic=lambda sig:'0x'+signing.oc.digest(sig.encode())
        self.assertEqual([log['topics'][0] for log in logs[:3]],[
            topic('ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)'),
            topic('Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)'),
            topic('ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)')])
        received=[i for i,log in enumerate(logs) if log['topics'][0]==topic('EtherReceived(uint256,uint256,address)')]
        moved=next(i for i,log in enumerate(logs) if log['topics'][0]==topic('LiquidityMoved(bytes32,bytes32,uint128)'))
        if pair=='ETH/USDC':
            self.assertEqual(len(received),1)
            self.assertTrue(2<received[0]<moved<len(logs)-1)
            self.assertEqual(logs[-1]['topics'][0],topic('EtherBalanceChanged(uint256,uint256,uint256,address)'))
        with closing(limits.connect(self.path)) as db:
            service_capital.Capital(db,fixtures.MANAGER,self.operator,rpc=c).load()
        return c,payload

    def move(self,pair,direction):
        c=signing.BoundedSigningTests.journey(self,pair,direction)
        with closing(limits.connect(self.path)) as db:
            service_capital.Capital(db,fixtures.MANAGER,self.operator,rpc=c).load()

    def test_native_eth_increase(self):self.move('ETH/USDC','increase')
    def test_native_eth_decrease(self):self.move('ETH/USDC','decrease')
    def test_native_btc_increase(self):self.move('USDC/cbBTC','increase')
    def test_native_btc_decrease(self):self.move('USDC/cbBTC','decrease')
