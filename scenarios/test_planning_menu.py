"""Synthetic shared two-pair menus through actual builder/check/chooser/wire.

Controlled wire-only replies are NOT model responses. No signing or network.
"""
import json
import socket
import sqlite3
import subprocess
import unittest
from contextlib import closing
from copy import deepcopy
from decimal import Context, localcontext
from decimal import Decimal as D
from unittest.mock import patch

import ai_choice as ac
import ai_client
import capped_fixture as f
import capped_recenter
import planning_menu
import portfolio
import service_execution
import service_mandate as sm
from test_choice_transport import decode_rows, option, request


class WireOnly:
    def __init__(self, pair, direction, old):
        self.pair, self.direction, self.old = pair, direction, old
        self.wires = []
        self.calls = 0

    def prepare(self, prompt):
        try:
            wire = ai_client.wire_request(prompt)
        except ValueError as error:
            print('WIRE_REFUSAL', str(error), len(json.loads(prompt)['features']['options']))
            raise
        self.wires.append(wire)
        return wire

    def __call__(self, prompt):
        _system, text = self.prepare(prompt)
        self.calls += 1
        wire = json.loads(text)
        rows = decode_rows(wire)
        index = next(i for i, row in enumerate(rows)
                     if row['pair'] == self.pair and row['action'] == 'RECENTER'
                     and (D(str(row.get('mintMax$', row['target$']))) < self.old) == (self.direction == 'decrease'))
        return json.dumps({'nonce':wire['nonce'], 'index':wire.get('replyIndex',list(range(wire['N'])))[index],
                           'choice':'RECENTER', 'reason':'ECONOMICS_OK'})


class SharedMenu(unittest.TestCase):
    def setUp(self):
        self.enterContext(localcontext(Context(prec=200)))
        self.enterContext(patch.object(socket.socket, 'connect', side_effect=AssertionError('network')))
        self.enterContext(patch.object(subprocess, 'Popen', side_effect=AssertionError('subprocess')))

    def shared(self):
        cases = [f.Case(False), f.Case(True)]
        other = '0x'+format(int(f.SALT, 16)+1, '064x')
        b = cases[1]
        # Unequal synthetic incumbents and $20 shared idle: both pairs have
        # feasible reduction/expansion, without promising sibling proceeds.
        b.row['liquidity'] = str(int(b.row['liquidity'])*6//5)
        raw = f.valuation.principal_amounts(int(b.row['liquidity']), b.row['tick_lower'],
            b.row['tick_upper'], int(b.v['positions'][0]['sqrt_price_x96']))
        b.v['positions'][0]['principal_raw'] = list(map(str, raw))
        b.v['positions'][0]['principal_usd'] = str(sum(D(n)*D(b.v['assets'][s]['price_usd'])/
            10**f.valuation.DECIMALS[s] for n, s in zip(raw, b.symbols)))
        for c in cases:
            c.v['assets']['USDC']['free_raw'] = '20000000'
        b.row['salt'] = other
        b.v['positions'][0]['salt'] = other
        b.h['positions'][other] = b.h['positions'].pop(f.SALT)
        originals = deepcopy([(c.row, c.v['positions'][0], c.h['positions'][c.row['salt']]) for c in cases])
        for i, c in enumerate(cases):
            sibling, priced, observed = deepcopy(originals[1-i])
            c.inv['positions'].append(sibling); c.inv['open_position_count'] = 2
            c.v['positions'].append(priced); c.v['open_position_count'] = 2
            c.h['positions'][sibling['salt']] = observed
            c.h['pools'].append(cases[1-i].h['pools'][0])
            for symbol, asset in c.v['assets'].items():
                asset['lp_principal_raw'] = str(sum(int(p['principal_raw'][p['symbols'].index(symbol)])
                    for p in c.v['positions'] if symbol in p['symbols']))
            c.v['principal_usd'] = str(D(20)+sum(D(p['principal_usd']) for p in c.v['positions']))
            portfolio.bind(c.v, c.inv)
        candidates, mandates = [], []
        for c in cases:
            generated = service_execution.candidates(f.MANAGER, f.OPERATOR, now=f.NOW,
                history=c.h, read=c.read, head=c.head)
            generated = [p for p in generated if capped_recenter.is_call(p.get('calldata'))
                         and p['expected_postconditions']['salt'] == c.row['salt']]
            # Tight funded caps collapse equivalent targets; input count is not
            # a public guarantee. Require unique fixed actions, not 27 copies.
            self.assertGreaterEqual(len(generated), 6)
            self.assertEqual(len({p['calldata'] for p in generated}), len(generated))
            for p in generated:
                _plan, evidence = c.evidence(p)
                sibling = deepcopy(c.inv['positions'][1])
                evidence['pools'].append(c.h['pools'][1])
                evidence['simulation']['positions'].append(sibling)
                evidence['simulation']['open_salts'] = [sibling['salt'], c.row['salt']]
                check = sm.check_factory(rpc=lambda *a, c=c: c.head, risk_report_provider=f.trusted_report,
                                         service_evidence=lambda evidence=evidence, **kw: deepcopy(evidence))
                with patch('controller._planner', return_value=c.read), patch.object(sm, 'snapshot', return_value=(c.inv, c.v)), patch('maintenance.simulate'):
                    m = check(p, manager=f.MANAGER, operator=f.OPERATOR, now=f.NOW, history=c.h)
                self.assertTrue(m['complete'])
                candidates.append(p); mandates.append(m)
        return candidates, mandates, cases[0].v, cases[0].h['pools']






if __name__ == '__main__':
    unittest.main()
