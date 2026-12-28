"""Offline real crypto, native controller, temporary journal, no persisted secrets."""
import json
import os
import sys
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import bounded_signing
import controller
import limits
import live_runner
import oracle_check as oc
import signer
import source_fixture
import test_admit497 as admission
import test_dual497 as dual
import test_fence497 as fence
import test_signer as synthetic
from test_service_provider import MANAGER


def forbidden(*a, **k):
    raise AssertionError('offline boundary invoked')


class BoundedSigningTests(unittest.TestCase):
    rows = admission.AdmissionTests.rows
    install_dual = dual.DualTests.install_dual
    run_selected = fence.FenceTests.run_selected

    def setUp(self):
        admission.AdmissionTests.setUp(self)
        synthetic.SignerTests.setUpClass()
        self.keys = synthetic.SignerTests()
        self.operator = self.keys.fixture['address'].lower()
        # Only synthetic external identities change. Runtime validators and all
        # planning/admission/reconciliation functions remain unmodified.
        for name,module in list(sys.modules.items()):
            if (name.startswith('test_') or name in ('source_fixture','capped_fixture')) and hasattr(module,'OPERATOR'):
                p=patch.object(module,'OPERATOR',self.operator); p.start(); self.addCleanup(p.stop)
        self.addCleanup(self.keys.fixture.clear)
        patch('socket.socket.connect',side_effect=forbidden).start()
        patch('socket.socket.connect_ex',side_effect=forbidden).start()
        self.policy = self.tx = self.raw = None

    def sign(self,c,tx,**policy):
        c.signs += 1
        self.assertEqual(self.rows("SELECT stage FROM controller_intents WHERE created>0"), [('signing',)])
        self.assertEqual(self.rows('SELECT count(*) FROM orders'), [(2,)])
        self.assertEqual(policy['operation'],'moveLiquidity')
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

    def recover(self,c):
        return controller.run(self.path,MANAGER,self.operator,risk_check=forbidden,
            sign=forbidden,post=forbidden,rpc=c,clock=lambda:int(c.head()['timestamp'],16),
            service_check=forbidden,service_evidence=forbidden)

    def journey(self,pair,direction,fault=None):
        c=self.install_dual()
        before=self.rows('SELECT * FROM orders')
        if fault == 'presign':
            def broken(tx,**policy):
                c.signs+=1
                raise ValueError('synthetic signer failure')
            sign=broken
        else:
            sign=lambda tx,**p:self.sign(c,tx,**p)
        if fault == 'postsign':
            real=sign
            def drift(tx,**p):
                result=real(tx,**p)
                c.extra_fee=10**18
                return result
            sign=drift
        result=self.run_selected(c,sign,c.post,pair,direction)
        if fault in ('presign','postsign'):
            self.assertEqual(result['status'],'REVIEW',result)
            self.assertEqual(c.posts,0)
            self.assertEqual(self.rows('SELECT * FROM orders'),before)
            self.assertEqual(self.recover(c)['reason'],'ambiguous_signing_intent')
            return c
        self.assertEqual(result['status'],'PENDING',result)
        self.assertEqual((c.signs,c.posts),(1,1))
        self.assertTrue(signer.validate_signed_transaction(self.raw,**self.policy)['sender']==self.operator)
        payload=self.rows('SELECT payload FROM controller_intents WHERE created>0')[0][0]
        self.assertTrue(self.raw not in payload and self.keys.fixture['pem'] not in payload)
        with patch('subprocess.Popen',side_effect=forbidden):
            self.assertEqual(self.recover(c)['status'],'PENDING')
            c.visible=True
            if fault == 'overspend':
                c.receipt['l1Fee']=hex(10**15)
                settle=limits.settle
                def crash(*a,**k):
                    settle(*a,**k)
                    raise OSError('synthetic crash after paid persistence')
                with patch.object(limits,'settle',side_effect=crash):
                    self.assertEqual(self.recover(c)['status'],'PENDING')
                paid,ceiling=self.rows('SELECT paid,ceiling FROM orders WHERE nonce=2')[0]
                self.assertGreater(paid,ceiling)
                self.assertEqual(self.rows('SELECT stage FROM controller_intents WHERE created>0'),[('fee_review',)])
                self.assertEqual(self.recover(c)['reason'],'fee_budget_exceeded')
                self.assertEqual(self.recover(c)['reason'],'fee_budget_exceeded')
                self.assertEqual((c.signs,c.posts),(1,1))
                return c
            if fault == 'revert':
                c.receipt.update(status='0x0',logs=[])
                for p,(position,sqrt,tick) in zip(c.parts,c.initial):
                    p.position,p.sqrt,p.tick=deepcopy(position),sqrt,tick
                c.free=deepcopy(c.pre_free);c.order=[0,1]
                result=self.recover(c)
                self.assertEqual(result['status'],'REVERTED',result)
                paid,success=self.rows('SELECT paid,success FROM orders WHERE nonce=2')[0]
                self.assertGreater(paid,0);self.assertEqual(success,0)
                self.assertEqual(self.recover(c)['status'],'REVIEW')
                self.assertEqual((c.signs,c.posts),(1,1))
                return c
            # Missing operation-local proof must not settle or trigger a resend.
            logs=c.receipt['logs'];c.receipt['logs']=[]
            self.assertEqual(self.recover(c)['status'],'PENDING')
            c.receipt['logs']=logs
            result=self.recover(c)
            self.assertEqual(result['status'],'SETTLED',result)
            self.assertEqual(self.recover(c)['reason'],'action_cooldown')
        self.assertEqual((c.signs,c.posts),(1,1))
        self.assertEqual(self.rows('SELECT * FROM orders WHERE nonce<2'),before)
        self.assertEqual(self.rows('SELECT stage FROM controller_intents WHERE created>0'),[('settled',)])
        return c
