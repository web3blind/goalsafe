"""Post-dispatch variation: real signing, synthetic chain, reopened controller."""
import json
from contextlib import closing
from copy import deepcopy
from unittest.mock import patch
import unittest

import entry
import inventory
import limits
import oracle_check as oc
import recenter_swap
import reconciliation as rec
import service_capital
import valuation
import test_bounded_signing497 as signing
from test_service_provider import MANAGER, encoded


class ActualSettlementTests(unittest.TestCase):
    setUp=signing.BoundedSigningTests.setUp
    rows=signing.BoundedSigningTests.rows
    install_dual=signing.BoundedSigningTests.install_dual
    run_selected=signing.BoundedSigningTests.run_selected
    sign=signing.BoundedSigningTests.sign
    recover=signing.BoundedSigningTests.recover

    def scenario(self,pair,kind,fault=None):
        c=self.install_dual();selected=int(pair=='USDC/cbBTC')
        before=self.rows('SELECT * FROM orders')
        mine=c.mine
        def changed():
            if kind=='price':
                p=c.parts[selected]
                limit=int(self.tx['data'][10+8*64:10+9*64],16)
                if selected:
                    w=[int(self.tx['data'][i:i+64],16) for i in range(10,len(self.tx['data']),64)]
                    approved=json.loads(self.rows('SELECT payload FROM controller_intents WHERE created>0')[0][0])['mandate']
                    forecast=next(r for r in approved['expected_service']['positions'] if int(r['salt'],16)==w[0])
                    lo,hi=(inventory.narrow_signed(n,24) for n in w[4:6])
                    candidates=[p.sqrt+sign*(p.sqrt//10**power) for power in range(12,2,-1) for sign in (-1,1)]
                    candidates += [(p.sqrt*(den-1)+limit)//den for den in (2,4,8,16,64,256,1024)]
                    valid=[]
                    for x in candidates:
                        out=(w[7]*x*x//2**192)*999500//1000000
                        released=valuation.principal_amounts(p.position[7],*p.position[5:7],x)
                        available=[c.free[oc.as_address(a)]+released[k]+(-w[7] if k==0 else out)
                                   for k,a in enumerate(p.position[:2])]
                        liquidity=entry._liquidity([min(n,cap) for n,cap in zip(available,w[10:12])],lo,hi,x-1)
                        if out>=w[9] and x-1>=limit and liquidity>=w[12] and liquidity!=int(forecast['liquidity']):
                            valid.append(x)
                    self.assertTrue(valid,'no admissible changed-liquidity fixture')
                    p.sqrt=valid[0]
                else:p.sqrt=p.sqrt*1000001//1000000
                while p.sqrt<valuation.sqrt_at_tick(p.tick):p.tick-=1
                while p.sqrt>=valuation.sqrt_at_tick(p.tick+1):p.tick+=1
                position,_,_=c.initial[selected]
                c.initial[selected]=(position,p.sqrt,p.tick)
            mine()
            if kind in ('fees','cbfees'):
                token=rec.USDC if kind=='fees' else valuation.TOKENS['cbBTC']
                amount=1000 if kind=='fees' else 3
                c.free[token]+=amount
                account=encoded(int(MANAGER,16))
                row=next(l for l in c.receipt['logs'] if l['address']==token)
                n=oc.words(row['data'],1)[0]
                row['data']=encoded(n+(amount if row['topics'][2]==account else -amount))
            if kind=='nativefees':
                amount=111;c.free[oc.ZERO]+=amount
                receive='0x'+oc.digest(b'EtherReceived(uint256,uint256,address)')
                change='0x'+oc.digest(b'EtherBalanceChanged(uint256,uint256,uint256,address)')
                for log in c.receipt['logs']:
                    if log['topics'][0]==receive:
                        for k in (1,2):log['topics'][k]=encoded(int(log['topics'][k],16)+amount)
                    elif log['topics'][0]==change:
                        log['topics'][2]=encoded(int(log['topics'][2],16)+amount)
            if kind=='gasfees':c.receipt['l1Fee']=hex(1500)
            words=[int(self.tx['data'][i:i+64],16) for i in range(10,len(self.tx['data']),64)]
            self.assertGreaterEqual(c.parts[selected].position[7],words[12])
            old=json.loads(self.rows('SELECT payload FROM controller_intents WHERE created>0')[0][0])['mandate']
            prior=next(p for p in old['prior_positions'] if int(p['salt'],16)==words[0])
            # A RED fixture must itself be a possible successful signed outcome.
            try:
                recenter_swap.swap_event(c.receipt['logs'],MANAGER,prior,old['expected_service']['swap_params'])
            except ValueError:
                self.fail('synthetic outcome violates the signed swap bounds')
        c.mine=changed
        direction='increase' if selected and kind=='price' else 'decrease'
        result=self.run_selected(c,lambda tx,**p:self.sign(c,tx,**p),c.post,pair,direction)
        self.assertEqual(result['status'],'PENDING',result)
        self.assertEqual((c.signs,c.posts),(1,1))
        with patch('subprocess.Popen',side_effect=signing.forbidden):
            self.assertEqual(self.recover(c)['status'],'PENDING')
            c.visible=True
            if fault=='matrix':self.attacks(c,selected)
            if fault=='crash':
                settle=limits.settle
                def committed(*a,**k):
                    settle(*a,**k)
                    raise OSError('synthetic crash after canonical fee commit')
                with patch.object(limits,'settle',side_effect=committed):
                    self.assertEqual(self.recover(c)['status'],'PENDING')
                self.assertIsNotNone(self.rows('SELECT paid FROM orders WHERE nonce=2')[0][0])
                self.assertIn('actual_service',json.loads(self.rows('SELECT payload FROM controller_intents WHERE created>0')[0][0]))
            result=self.recover(c)
            self.assertEqual(result['status'],'SETTLED',result)
            self.assertEqual(self.recover(c)['reason'],'action_cooldown')
        self.assertEqual((c.signs,c.posts),(1,1))
        self.assertEqual(self.rows('SELECT * FROM orders WHERE nonce<2'),before)
        paid,success=self.rows('SELECT paid,success FROM orders WHERE nonce=2')[0]
        expected_paid=int(c.receipt['gasUsed'],16)*int(c.receipt['effectiveGasPrice'],16)+int(c.receipt['l1Fee'],16)+100
        self.assertEqual((paid,success),(expected_paid,1))
        payload=json.loads(self.rows('SELECT payload FROM controller_intents WHERE created>0')[0][0])
        outcome=payload['actual_service'];expected=payload['mandate']['expected_service']
        if kind=='price':
            self.assertNotEqual(next(p['liquidity'] for p in outcome['positions'] if p['salt']==outcome['salt']),
                                next(p['liquidity'] for p in expected['positions'] if p['salt']==outcome['salt']))
        elif kind in ('fees','nativefees','cbfees'):
            token={'fees':rec.USDC,'nativefees':oc.ZERO,'cbfees':valuation.TOKENS['cbBTC']}[kind]
            self.assertEqual(outcome['balances'][token]-int(expected['balances'][token]),
                             {'fees':1000,'nativefees':111,'cbfees':3}[kind])
        text=self.rows('SELECT payload FROM service_capital')[0][0];state=json.loads(text)
        self.assertEqual(state['balances'],outcome['balances'])
        self.assertEqual(state['positions'],outcome['positions'])
        self.assertEqual(state['last_digest'],c.digest)
        change=state['origin']['confirmed_returns'][-1]
        self.assertEqual(change['actual_service'],outcome)
        self.assertEqual(change['minted_usdc_raw'],outcome['mint_raw'][int(pair=='ETH/USDC')])
        if kind=='fees':self.assertGreaterEqual(change['excluded_excess_raw'],1000)
        # Reopened canonical replay must not trust a saved/forwarded actual flag.
        with closing(limits.connect(self.path)) as db:
            capital=service_capital.Capital(db,MANAGER,self.operator,rpc=c)
            capital.load()
            forged=deepcopy(outcome);forged['balances'][rec.USDC]+=1
            with self.assertRaises(ValueError):capital.settled(c.digest,payload['mandate'],c,forged)
            self.assertEqual(db.execute('SELECT payload FROM service_capital').fetchone()[0],text)
            original=db.execute('SELECT payload FROM controller_intents WHERE created>0').fetchone()[0]
            changed=json.loads(original);changed['actual_service']=forged
            with db:db.execute('UPDATE controller_intents SET payload=? WHERE created>0',(json.dumps(changed),))
            with self.assertRaises(ValueError):
                service_capital.Capital(db,MANAGER,self.operator,rpc=c).load()
            with db:db.execute('UPDATE controller_intents SET payload=? WHERE created>0',(original,))
            service_capital.Capital(db,MANAGER,self.operator,rpc=c).load()
        return c,payload

    def attacks(self,c,selected):
        original_receipt=deepcopy(c.receipt);original_free=c.free.copy()
        original_parts=deepcopy([(p.position,p.sqrt,p.tick) for p in c.parts])
        modify='0x'+oc.digest(b'ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)')
        swap='0x'+oc.digest(b'Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)')
        moved='0x'+oc.digest(b'LiquidityMoved(bytes32,bytes32,uint128)')
        receive='0x'+oc.digest(b'EtherReceived(uint256,uint256,address)')
        kinds=['burn','mint_event','range','salt','pool','input','minout','floor','cap','sibling',
               'unattributed_token','third_party_token','moved_source']
        if selected==0:kinds+=['native_credit','native_sender','native_missing']
        for kind in kinds:
            with self.subTest(tamper=kind):
                c.receipt=deepcopy(original_receipt);c.free=original_free.copy()
                for p,(position,sqrt,tick) in zip(c.parts,original_parts):p.position,p.sqrt,p.tick=deepcopy(position),sqrt,tick
                mods=[l for l in c.receipt['logs'] if l['topics'][0]==modify]
                sl=next(l for l in c.receipt['logs'] if l['topics'][0]==swap)
                if kind in ('burn','mint_event','range','salt'):
                    log=mods[0] if kind=='burn' else mods[1]
                    words=oc.words(log['data'],4);index={'burn':2,'mint_event':2,'range':0,'salt':3}[kind]
                    words[index]=(words[index]+(60 if kind=='range' else 1))%2**256
                    log['data']=encoded(*words)
                elif kind=='pool':sl['topics'][1]=encoded(99)
                elif kind in ('input','minout'):
                    words=oc.words(sl['data'],6);source=int(selected==0)
                    words[source if kind=='input' else 1-source]=(words[source]+1)%2**256 if kind=='input' else 1
                    sl['data']=encoded(*words)
                elif kind=='floor':c.parts[selected].position[7]=1
                elif kind=='cap':c.parts[selected].position[7]*=1000000
                elif kind=='sibling':c.parts[1-selected].position[7]+=1
                elif kind=='unattributed_token':c.free[rec.USDC]+=1
                elif kind=='third_party_token':
                    log=next(l for l in c.receipt['logs'] if l['address']==rec.USDC)
                    log['topics'][1 if log['topics'][2]==encoded(int(MANAGER,16)) else 2]=encoded(123)
                elif kind=='moved_source':next(l for l in c.receipt['logs'] if l['topics'][0]==moved)['data']=encoded(1)
                elif kind=='native_credit':c.free[oc.ZERO]+=1
                elif kind=='native_sender':next(l for l in c.receipt['logs'] if l['topics'][0]==receive)['topics'][3]=encoded(123)
                elif kind=='native_missing':c.receipt['logs']=[l for l in c.receipt['logs'] if l['topics'][0]!=receive]
                self.assertEqual(self.recover(c)['status'],'PENDING')
                self.assertEqual(self.rows('SELECT paid FROM orders WHERE nonce=2'),[(None,)])
                self.assertEqual((c.signs,c.posts),(1,1))
        c.receipt=original_receipt;c.free=original_free
        for p,(position,sqrt,tick) in zip(c.parts,original_parts):p.position,p.sqrt,p.tick=deepcopy(position),sqrt,tick

    def test_crash_after_paid_actual_reopen(self):self.scenario('ETH/USDC','price','crash')
    def test_eth_price_after_dispatch_settles(self):self.scenario('ETH/USDC','price')
    def test_btc_price_after_dispatch_settles(self):self.scenario('USDC/cbBTC','price')
    def test_eth_usdc_fee_growth_after_dispatch_settles(self):self.scenario('ETH/USDC','fees')
    def test_btc_usdc_fee_growth_after_dispatch_settles(self):self.scenario('USDC/cbBTC','fees')
    def test_native_fee_growth_with_transaction_local_events(self):self.scenario('ETH/USDC','nativefees')
    def test_cbbtc_fee_growth_not_new_allowance(self):self.scenario('USDC/cbBTC','cbfees')
    def test_actual_network_fee_growth_accounted(self):self.scenario('ETH/USDC','gasfees')
    def test_eth_tamper_matrix_before_valid_reopen(self):self.scenario('ETH/USDC','price','matrix')
    def test_btc_tamper_matrix_before_valid_reopen(self):self.scenario('USDC/cbBTC','price','matrix')
