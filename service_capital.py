"""Documented surviving-USDC allowance, local to the existing journal.

Enrollment independently verifies canonical funding and complete USDC transfers;
operator confirmation or whole NAV cannot create provenance. Every admission
revalidates the source, complete raw baseline and gross signed funding bound.
Only bounded, reconciled settlement advances the baseline, recycling proven USDC
mint principal, never fees, external ETH/cbBTC or gifts. No automatic enrollment/reset,
signing or live-journal writes are performed by the origin reader.
"""
import json
from copy import deepcopy
from decimal import Decimal as D

import capital_origin
import capped_recenter
import portfolio
import reconciliation as rec
import valuation


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def positions(rows):
    return [{k: r[k] for k in (*rec.POSITION_FIELDS, 'liquidity')} for r in rows]


def balances(value):
    return {valuation.TOKENS[s]: int(a['free_raw']) for s, a in value['assets'].items()}


def enroll(db, manager, operator, inv, value, *, confirmed_usd, origin=None):
    """Enroll only independently acquired, surviving initial USDC; never whole NAV."""
    portfolio.bind(value, inv)
    cap = D(confirmed_usd)
    source = origin or capital_origin.JournalSource(capital_origin.db_path(db))
    require(type(source) is capital_origin.JournalSource, 'canonical origin source required')
    proof = source.verify(manager, operator, inv, value)
    mark = D(proof['controlled_usdc_raw']) * D(value['assets']['USDC']['price_usd']) / 10**6
    require(cap.is_finite() and 0 < cap <= 50 and 0 < mark <= cap,
            'unconfirmed capital amount')
    require(not db.execute("SELECT 1 FROM controller_intents i WHERE i.stage IS NULL OR "
            "(i.stage!='settled' AND NOT (i.stage IN ('reviewed_unposted','rejected_unposted') "
            "AND NOT EXISTS (SELECT 1 FROM orders o WHERE o.digest=i.digest)))").fetchone(),
            'unresolved capital reservation')
    with db:
        db.execute('CREATE TABLE IF NOT EXISTS service_capital '
                   '(singleton INTEGER PRIMARY KEY CHECK(singleton=1), payload TEXT NOT NULL) STRICT')
        require(not db.execute('SELECT 1 FROM service_capital').fetchone(), 'capital already enrolled')
        payload = {'manager': manager, 'operator': operator, 'ceiling': str(cap),
            'prices': {s: str(a['price_usd']) for s, a in value['assets'].items()},
            'positions': positions(inv['positions']), 'balances': balances(value), 'last_digest': None,
            'origin': proof}
        db.execute('INSERT INTO service_capital VALUES(1,?)', (json.dumps(payload, sort_keys=True),))


class Capital:
    def __init__(self, db, manager, operator, *, origin=None, rpc=None):
        self.db, self.manager, self.operator = db, manager, operator
        self.origin, self.rpc = origin, rpc
        require(origin is None or type(origin) is capital_origin.JournalSource, 'canonical origin source required')

    def load(self):
        require(self.db.execute("SELECT 1 FROM sqlite_master WHERE name='service_capital'").fetchone(),
                'confirmed capital required')
        row = self.db.execute('SELECT payload FROM service_capital WHERE singleton=1').fetchone()
        require(row is not None, 'confirmed capital required')
        data = json.loads(row[0])
        require(data['manager'] == self.manager and data['operator'] == self.operator,
                'capital identity mismatch')
        require(isinstance(data.get('origin'), dict), 'documented capital origin required')
        if self.origin is None:
            self.origin = capital_origin.JournalSource(capital_origin.db_path(self.db), rpc=self.rpc,
                                                       snapshot_cache=True)
        proof = self.origin.at(self.manager, self.operator, data['origin']['block'])
        require(proof == data['origin'] and proof['balances'] == data['balances']
                and proof['positions'] == data['positions'], 'capital origin predecessor mismatch')
        return data

    def check(self, candidate, approved, value):
        opening = candidate.get('action') == 'OPEN'
        topping = candidate.get('action') == 'TOPUP'
        if not opening and not topping and not capped_recenter.is_call(candidate['calldata']):
            return
        data = self.load()
        if value['block'] == data['origin']['block']:
            # load() has just revalidated this exact canonical predecessor. The
            # position/balance binding below is still mandatory; do not replay
            # the same receipts/history twice for an identical immutable pin.
            require(value['block_hash'] == data['origin']['block_hash'], 'capital snapshot hash changed')
            current = data['origin']
        else:
            current = self.origin.verify(self.manager, self.operator,
                {'positions': approved['prior_positions'], 'block': value['block'], 'block_hash': value['block_hash']}, value,
                finalized=False)
        require(current['controlled_usdc_raw'] == data['origin']['controlled_usdc_raw'],
                'controlled capital allowance changed')
        require(positions(approved['prior_positions']) == data['positions']
                and balances(value) == data['balances'], 'controlled capital snapshot changed')
        if topping:
            import topup

            plan = topup.decode(candidate, {'positions': approved['prior_positions'],
                'block': value['block'], 'block_hash': value['block_hash']}, self.manager, self.operator)
            topup.capital_bound(plan, data['origin']['controlled_usdc_raw'])
            require(plan.leg==approved['approved_leg'] and candidate['calldata']==approved['calldata']
                and list(plan.words)==approved['expected_service']['topup_words'],'topup capital calldata mismatch')
            topup.exposure(plan,value)
            frozen=deepcopy(value)
            for s,a in frozen['assets'].items():a['price_usd']=data['prices'][s]
            for row in frozen['positions']:
                row['principal_usd']=str(sum(D(n)*D(data['prices'][s])/10**valuation.DECIMALS[s]
                    for n,s in zip(row['principal_raw'],row['symbols'])))
            topup.exposure(plan,frozen)
            after=deepcopy(frozen);after['_prior_positions']=approved['expected_service']['positions']
            target=next(r for r in after['positions'] if r['salt']==plan.salt)
            target['sqrt_price_x96']=str(approved['expected_service']['mint_sqrt_price_x96'])
            for s,a in after['assets'].items():a['free_raw']=str(approved['expected_service']['balances'][valuation.TOKENS[s]])
            require(portfolio.committed(after)<=D(data['ceiling']),'confirmed capital ceiling')
            return
        if opening:
            leg=approved['approved_leg']
            rec._approved_allocate(candidate['calldata'],leg,approved['expected_position'])
            gross=leg['swap_amount_in']+leg['amount0_desired' if leg['zero_for_one'] else 'amount1_desired']
            require(0 < gross <= candidate['principal'] <= data['origin']['controlled_usdc_raw'],
                    'OPEN exceeds documented USDC principal')
            return
        plan = capped_recenter.decode(candidate,
            {'positions': approved['prior_positions'], 'block': value['block'], 'block_hash': value['block_hash']},
            self.manager, self.operator)
        require(list(plan.params) == approved['expected_service']['swap_params']
                and candidate['calldata'] == approved['calldata'], 'capital calldata mismatch')
        capital_origin.projected_budget(plan, data['origin']['controlled_usdc_raw'])
        for token, before in data['balances'].items():
            if token != rec.USDC:
                require(int(approved['expected_service']['balances'][token]) >= int(before),
                        'uncredited volatile balance spent')
        capped_recenter.allocation_bounds(plan, value, candidate['allocation']['target_usd'])
        frozen = deepcopy(value)
        for s, a in frozen['assets'].items():
            a['price_usd'] = data['prices'][s]
        # Original prices cannot be replaced by favorable new FX; present prices
        # are checked separately by the mandate. New fees/gifts are never a top-up.
        capped_recenter.allocation_bounds(plan, frozen, candidate['allocation']['target_usd'])
        after = deepcopy(frozen)
        after['_prior_positions'] = approved['expected_service']['positions']
        for s, a in after['assets'].items():
            a['free_raw'] = str(approved['expected_service']['balances'][valuation.TOKENS[s]])
        require(portfolio.committed(after) <= D(data['ceiling']), 'confirmed capital ceiling')

    def settled(self, digest, approved, rpc, actual_service=None):
        enrolled = self.db.execute("SELECT 1 FROM sqlite_master WHERE name='service_capital'").fetchone()
        if not enrolled and not capped_recenter.is_call(approved.get('calldata')) and approved.get('action')!='TOPUP':
            return
        data = self.load()
        receipt = rpc('eth_getTransactionReceipt', ['0x'+digest])
        proof = self.origin.at(self.manager, self.operator, rec.quantity(receipt['blockNumber']))
        if actual_service is not None:
            witnessed = (proof['transitions'][-1].get('actual_service') if approved['action']=='TOPUP'
                else proof['confirmed_returns'][-1].get('actual_service') if proof['confirmed_returns'] else None)
            require(witnessed==actual_service and actual_service['digest']==digest,
                    'capital actual witness changed')
        if data['last_digest'] == digest:
            require(proof == data['origin'], 'capital replay origin mismatch')
            return
        require(positions(approved['prior_positions']) == data['positions'], 'capital settlement predecessor')
        previous=data['origin']['transitions']
        require(proof['transitions'][:-1]==previous and len(proof['transitions'])==len(previous)+1
                and proof['transitions'][-1]['digest']==digest
                and proof['transitions'][-1]['action']==approved['action'], 'capital transition predecessor')
        if proof['transitions'][-1].get('success') is False:
            for key in ('controlled_usdc_raw','principal_basis_raw','positions','balances','confirmed_returns'):
                require(proof[key]==data['origin'][key], 'revert changed capital '+key)
            self._save(data,proof,digest)
            return
        if approved['action']=='TOPUP':
            change=proof['transitions'][-1];outcome=change['actual_service']
            require(proof['controlled_usdc_raw']==data['origin']['controlled_usdc_raw']-outcome['gross_usdc_debit_raw'],
                'topup gross capital debit mismatch')
            require(proof['confirmed_returns']==data['origin']['confirmed_returns'],'topup cannot credit returns')
            basis=deepcopy(data['origin']['principal_basis_raw'])
            basis[outcome['salt']]+=outcome['minted_usdc_raw']
            require(proof['principal_basis_raw']==basis and proof['positions']==outcome['positions']
                and proof['balances']==outcome['balances'],'topup basis/actual witness mismatch')
            self._save(data,proof,digest)
            return
        if approved['action'] in ('CLAIM','OPEN'):
            change=proof['transitions'][-1]
            debit=-change['usdc_net_raw'] if approved['action']=='OPEN' else 0
            require(proof['controlled_usdc_raw']==data['origin']['controlled_usdc_raw']-debit,
                    'capital non-recycling transition mismatch')
            require(proof['confirmed_returns']==data['origin']['confirmed_returns'], 'unexpected return credit')
            if approved['action']=='CLAIM':
                require(proof['principal_basis_raw']==data['origin']['principal_basis_raw'], 'CLAIM principal changed')
            self._save(data,proof,digest)
            return
        candidate = {'action': 'RECENTER', 'calldata': approved['calldata'], 'principal': 0}
        plan = capped_recenter.decode(candidate,
            {'positions': approved['prior_positions'], 'block': proof['block'], 'block_hash': proof['block_hash']},
            self.manager, self.operator)
        capital_origin.projected_budget(plan, data['origin']['controlled_usdc_raw'])
        old_returns=data['origin']['confirmed_returns']
        require(len(proof['confirmed_returns'])==len(old_returns)+1
                and proof['confirmed_returns'][:-1]==old_returns, 'capital return predecessor mismatch')
        change=proof['confirmed_returns'][-1]
        require(change['digest']==digest, 'capital return digest mismatch')
        remaining=(data['origin']['controlled_usdc_raw']+change['credited_principal_raw']
                   -change['actual_debit_raw'])
        require(proof['controlled_usdc_raw'] == remaining, 'capital settlement allowance mismatch')
        outcome = change['actual_service']
        require(actual_service is None or actual_service==outcome, 'capital actual outcome mismatch')
        require(outcome['digest']==digest and proof['positions']==outcome['positions']
                and proof['balances']==outcome['balances'], 'capital canonical actual mismatch')
        for token, before in data['balances'].items():
            if token != rec.USDC:
                require(proof['balances'][token] >= before, 'uncredited volatile balance spent')
        self._save(data,proof,digest)

    def _save(self, data, proof, digest):
        data['positions'] = proof['positions']
        data['balances'] = proof['balances']
        data['origin'] = proof
        data['last_digest'] = digest
        self.db.execute('UPDATE service_capital SET payload=? WHERE singleton=1',
                        (json.dumps(data, sort_keys=True),))
