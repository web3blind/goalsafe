"""Real controller/service/SQLite; only synthetic chain and crypto boundaries."""
import json
import os
import sqlite3
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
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
from test_mandate import trusted_report
from test_service_provider import HELPER_CODE, MANAGER, NOW, OPERATOR, encoded


class Chain(f.SwapTransport):
    """Result-only ABI transport; no substituted planners, mandates or recovery."""
    def __init__(self, btc):
        super().__init__(btc)
        self.pre_position = self.position[:]
        self.pre_free = self.free.copy()
        self.pre_sqrt, self.pre_tick = self.sqrt, self.tick
        self.signed = None
        self.signs = self.posts = 0
        self.receipt = None
        self.visible = False
        self.raw = b'\x02synthetic-no-signature'
        self.digest = oc.digest(self.raw)
        self.extra_fee = 1000
        self.operator_balance = 10**15
        self.on_sign = None
        self.action_base = 10000

    def head(self, number=None):
        h = super().head(number)
        h['parentHash'] = '0x'+format(int(h['number'],16)-1,'064x')
        return h

    def __call__(self, method, params):
        if method in ('eth_call','eth_getCode','eth_getBalance') and isinstance(params[-1],str):
            tag = params[-1]
            number = self.safe_number if tag == 'safe' else self.current if tag == 'latest' else int(tag,16)
            params = [*params[:-1], {'blockHash':self.head(number)['hash'],'requireCanonical':True}]
        if method == 'eth_getBlockByNumber' and params[0] == 'latest':
            return self.head()
        if method == 'eth_getLogs' and params[0]['address'] == MANAGER:
            return []
        if method == 'eth_getTransactionCount':
            return hex(int(self.receipt is not None))
        if method == 'eth_getTransactionReceipt':
            return deepcopy(self.receipt) if self.visible else None
        if method == 'eth_getTransactionByHash':
            return dict(hash='0x'+self.digest, blockHash=self.head(self.action_base+2)['hash'],
                blockNumber=hex(self.action_base+2), transactionIndex='0x0',
                **{'from': OPERATOR, 'to': MANAGER}, type='0x2', input=self.signed['data'],
                value='0x0', accessList=[], nonce='0x0', chainId=hex(8453))
        if method == 'eth_estimateGas':
            return hex(self.gas)
        if method == 'eth_getBalance' and params[0] == OPERATOR:
            return hex(self.operator_balance)
        if method == 'eth_call':
            call, pin = params
            for name, result in [('getL1FeeUpperBound(uint256)',self.extra_fee),
                                 ('getOperatorFee(uint256)',100), ('isJovian()',0),
                                 ('PRODUCT_ID()',3001)]:
                if call['data'][:10] == sp.data(name)[:10]:
                    return encoded(result)
        if method in ('eth_call','eth_getBalance') and self.receipt is not None:
            pin = params[-1]
            n = int(pin['blockHash'],16) if isinstance(pin,dict) else int(pin,16)
            if n < self.action_base+2:
                current = self.position,self.free,self.sqrt,self.tick
                try:
                    self.position,self.free,self.sqrt,self.tick = (self.pre_position,self.pre_free,
                        self.pre_sqrt,self.pre_tick)
                    return super().__call__(method,params)
                finally:
                    self.position,self.free,self.sqrt,self.tick = current
        return super().__call__(method,params)

    def view(self, call, pin, position, free):
        if call['data'][:10] == sp.data('poolManager()')[:10]:
            return encoded(int(inventory.POOL_MANAGER,16))
        if call['data'][:10] == sp.data('latestRoundData()')[:10]:
            answer = oc.words(super().view(call,pin,position,free),5)
            n = int(pin['blockHash'],16) if isinstance(pin,dict) else int(pin,16)
            t = int(self.head(n)['timestamp'],16)
            return encoded(answer[0],answer[1],t-20,t-10,answer[4])
        return super().view(call,pin,position,free)

    def sign(self, tx, **policy):
        assert tx == policy['approved_transaction']
        self.signed = deepcopy(tx)
        self.signs += 1
        self.current = self.action_base+1  # New latest pin AFTER the first real gate.
        if self.on_sign:
            self.on_sign(self)
        return {'raw_transaction':'0x'+self.raw.hex()}

    def validate(self, raw, **policy):
        assert raw == '0x'+self.raw.hex() and policy['approved_transaction'] == self.signed
        return {'raw_transaction':raw, 'transaction_hash':'0x'+self.digest}

    def post(self, raw):
        assert raw == self.raw
        self.posts += 1
        self.mine()
        # Unknown transport outcome. The real journal must recover, never retry.
        raise TimeoutError('synthetic unknown post outcome')

    def mine(self):
        words = [int(self.signed['data'][i:i+64],16) for i in range(10,len(self.signed['data']),64)]
        self.current = self.safe_number = self.action_base+2
        old = self.position[:]
        direction, amount = bool(words[6]), words[7]
        output = ((amount*self.sqrt**2//2**192 if direction else amount*2**192//self.sqrt**2)*999500//1000000)
        sqrt = self.sqrt+(-1 if direction else 1)
        tick = self.tick-(1 if sqrt < valuation.sqrt_at_tick(self.tick) else 0)
        self.position[5:7] = [inventory.narrow_signed(words[4],24),inventory.narrow_signed(words[5],24)]
        pair = [oc.as_address(n) for n in self.position[:2]]
        released = valuation.principal_amounts(old[7],*old[5:7],self.sqrt)
        for i,a in enumerate(pair):
            self.free[a] += released[i]+(-amount if a == rec.USDC else output)
        self.position[7] = entry._liquidity([min(self.free[a],words[10+i]) for i,a in enumerate(pair)],
                                           *self.position[5:7],sqrt)
        self.position[8] = int(self.head()['timestamp'],16)
        minted = decision._amounts(self.position[7],*self.position[5:7],sqrt)
        for i,a in enumerate(pair):
            self.free[a] -= minted[i]
        self.sqrt,self.tick = sqrt,tick
        self.receipt = dict(transactionHash='0x'+self.digest,blockHash=self.head()['hash'],
            blockNumber=self.head()['number'],transactionIndex='0x0',
            **{'from':OPERATOR,'to':MANAGER},type='0x2',status='0x1',gasUsed=hex(self.gas),
            effectiveGasPrice='0x1',l1Fee='0x3e8',operatorFeeScalar='0x0',operatorFeeConstant='0x64',logs=[])
        pid = '0x'+oc.digest(entry.depth.abi(*old[:5]))
        account = encoded(int(MANAGER,16))
        modify = 'ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)'
        self.log(inventory.POOL_MANAGER,modify,[pid,account],encoded(*old[5:7],-old[7],7))
        self.log(inventory.POOL_MANAGER,'Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)',
            [pid,account],encoded(*((-amount,output) if direction else (output,-amount)),sqrt,10**18,tick,500))
        self.log(inventory.POOL_MANAGER,modify,[pid,account],encoded(*self.position[5:7],self.position[7],7))
        for a in pair:
            if a == oc.ZERO:
                continue
            delta = self.free[a]-self.pre_free[a]
            parties = [inventory.POOL_MANAGER,MANAGER] if delta >= 0 else [MANAGER,inventory.POOL_MANAGER]
            self.log(a,'Transfer(address,address,uint256)',[encoded(int(a,16)) for a in parties],encoded(abs(delta)))
        before,after=self.pre_free[oc.ZERO],self.free[oc.ZERO]
        if after!=before:
            assert after>before
            self.log(MANAGER,'EtherReceived(uint256,uint256,address)',
                [encoded(after),encoded(after-before),encoded(int(inventory.POOL_MANAGER,16))],'0x')
        # ed4f5c3: net settlement/receive precedes the inner move event;
        # the outer fixEtherBalance modifier emits its witness last.
        self.log(MANAGER,'LiquidityMoved(bytes32,bytes32,uint128)',
                 [encoded(words[0]),encoded(words[3])],encoded(words[1]))
        if after!=before:
            self.log(MANAGER,'EtherBalanceChanged(uint256,uint256,uint256,address)',
                [encoded(before),encoded(after),encoded(0)],encoded(int(OPERATOR,16)))

    def log(self, address, sig, topics, data):
        self.receipt['logs'].append({k:self.receipt[k] for k in ('transactionHash','blockHash','blockNumber','transactionIndex')}
            | {'address':address,'topics':['0x'+oc.digest(sig.encode()),*topics],'data':data,'removed':False,
                   'logIndex':hex(len(self.receipt['logs']))})


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(dir=os.environ['TMPDIR'])
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'synthetic.sqlite'
        limits.initialize(self.path)
        # Synthetic helper identity is the cryptographic code-attestation seam.
        self.addCleanup(patch.stopall)
        patch.object(sp,'MULTICALL_CODE_HASH',oc.digest(bytes.fromhex(HELPER_CODE[2:]))).start()
        patch('socket.create_connection',side_effect=AssertionError('network forbidden')).start()
        patch('requests.sessions.Session.request',side_effect=AssertionError('network forbidden')).start()

    def install(self, btc, enrolled=True):
        c = Chain(btc)
        with closing(limits.connect(self.path)) as db:
            controller._schema(db,MANAGER,OPERATOR)
            for n in (9940,9970):
                c.current = c.safe_number = n
                service_history.observe(db,MANAGER,OPERATOR,rpc=c,now=int(c.head()['timestamp'],16))
            c.current = c.safe_number = 10000
            inv = inventory.collect(MANAGER,rpc=c)
            value = valuation.collect(MANAGER,rpc=c)
            if enrolled:
                import source_fixture
                source_fixture.install(c,db,self)
        self.provider = sp.ServiceProvider(MANAGER,OPERATOR,rpc=c,clock=lambda:int(c.head()['timestamp'],16))
        self.addCleanup(self.provider.close)
        self.check = sm.check_factory(rpc=c,risk_report_provider=trusted_report,service_evidence=self.provider)
        return c

    def cycle(self,c):
        with patch.object(controller,'_require_signer_support'), patch.object(controller.signer,'validate_signed_transaction',side_effect=c.validate):
            return controller.run(self.path,MANAGER,OPERATOR,risk_check=lambda *a,**k:None,
                sign=c.sign,post=c.post,rpc=c,clock=lambda:int(c.head()['timestamp'],16),
                service_check=self.check,service_evidence=self.provider)

    def admit(self, c, *, choose=True):
        import service_execution
        with closing(limits.connect(self.path)) as db:
            observed = service_history.observe(db,MANAGER,OPERATOR,rpc=c,now=NOW)
            self.offered = []
            def select(options,value,pools,mandates):
                moves = [p for p in options if cr.is_call(p['calldata'])]
                self.offered.extend(deepcopy(moves))
                return moves[0] if moves and choose else None
            with patch.object(controller,'_require_signer_support'), patch.object(controller.signer,'validate_signed_transaction',side_effect=c.validate):
                return service_execution.admit(self.path,db,observed,MANAGER,OPERATOR,
                    check=self.check,provider=self.provider,sign=c.sign,post=c.post,rpc=c,
                    clock=lambda:int(c.head()['timestamp'],16),select=select)

    def rows(self, sql):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(sql).fetchall()





    def native_vote(self, btc):
        c = self.install(btc)
        report = trusted_report(manager=MANAGER,operator=OPERATOR,block_hash=c.head()['hash'],
                                assets=('ETH','USDC','cbBTC') if btc else ('ETH','USDC'),now=NOW)
        requests = []
        def advisor(prompt):
            data = json.loads(prompt)
            requests.append(data)
            options = data['features']['options']
            selected = next(o for o in options if o['action']=='RECENTER')
            return json.dumps({'nonce':data['nonce'],'choice':'RECENTER','reason':'RISK_OK','index':selected['index']})
        import events
        stamp = events.utcnow().isoformat()
        rss = ('<rss><channel><lastBuildDate>'+stamp+'</lastBuildDate><item><pubDate>'+stamp
               +'</pubDate><title>Synthetic documentation publication</title>'
               '<link>https://blog.ethereum.org/synthetic-offline-only</link></item></channel></rss>').encode()
        with patch.object(controller,'_require_signer_support'), patch.object(controller.signer,'validate_signed_transaction',side_effect=c.validate), \
                patch('events.fetch_public',return_value=rss):
            result = controller.run(self.path,MANAGER,OPERATOR,risk_check=lambda *a,**k:None,
                sign=c.sign,post=c.post,rpc=c,clock=lambda:int(c.head()['timestamp'],16),
                service_check=self.check,service_evidence=self.provider,advisor=advisor,
                risk_source=SimpleNamespace(report=report))
        self.assertEqual(result['status'],'PENDING', (result.get('reason'),len(requests),
            self.rows("SELECT features FROM ai_decisions"), report))
        self.assertEqual(len(requests),1)
        self.assertEqual((c.signs,c.posts),(1,1))
        c.visible = True
        self.assertEqual(self.cycle(c)['status'],'SETTLED')
