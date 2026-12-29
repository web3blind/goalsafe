"""Minimal positive provenance: the surviving original USDC, not whole NAV.

Only canonical 50-USDC funding and transaction-attributed subsequent USDC flows
are credited. Live LPs, external ETH/cbBTC, gifts, claimed/unclaimed fees and
favorable marks never replenish this allowance. GROSS USDC reservations precede
execution; final reconciliation charges actual debit and returns only the smaller
of confirmed burned USDC principal and its documented USDC mint basis. No volatile
principal is marked or credited. A volatile mint must be covered by this transaction's
minimum swap output; existing volatile inventory is never funding. No native
funding-history requirement is needed for this isolated, USDC-only allowance.
RPC honesty/completeness and the project's fixed deployed-contract semantics
remain assumptions; this is not trace-based profit attribution or a signing permit.
"""
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from copy import deepcopy
from pathlib import Path

import capped_recenter
import decision
import inventory
import limits
import oracle_check as oc
import reconciliation as rec
import service_provider
import service_reconciliation
import valuation

FUNDING_BLOCK = 71306959  # Discovered through historical balanceOf, then receipt/log verified.
TRANSFER = '0x'+oc.digest(b'Transfer(address,address,uint256)')


def require(ok, reason):
    if not ok:
        raise ValueError('capital origin: '+reason)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def db_path(db):
    paths = [r[2] for r in db.execute('PRAGMA database_list') if r[1]=='main']
    require(len(paths)==1 and paths[0], 'file-backed journal required')
    return paths[0]


def projected_budget(plan, available):
    """All signed outcomes are covered without spending preexisting volatile idle."""
    currencies = (plan.position.currency0, plan.position.currency1)
    source = 0 if plan.params[2] else 1
    require(currencies[source]==rec.USDC, 'only documented USDC swap input')
    amount, minimum = plan.params[3], plan.params[5]
    caps = plan.params[6:8]
    require(amount>0 and minimum>0 and caps[1-source]<=minimum,
            'volatile mint exceeds documented swap output')
    gross = amount+caps[source]
    require(0<gross<=available, 'documented USDC exhausted')
    return available-gross


def _position_rows(rows):
    return [{k:r[k] for k in (*rec.POSITION_FIELDS,'liquidity')} for r in rows]


class _SnapshotReads:
    """One origin reader's immutable prefix, never a mandate or a moving tag.

    Reuse is opt-in and limited to 60 monotonic seconds from acquisition (not
    last use). A successful full proof seals entries under its canonical anchor;
    every subsequent proof checks that old anchor live before using its prefix.
    Journal/identity/transport changes discard all entries. No failure is cached.
    Receipts, transactions, headers, chain, safe/latest and burn fences stay live.
    """
    def __init__(self):
        self.entries = {}
        self.anchor = None
        self.scope = None

    def collect(self, source, scope, height, rpc, manager, operator, rows, intents, finalized):
        if self.scope != scope:
            self.entries.clear()
            self.anchor = None
        self.scope = scope
        if self.anchor is not None:
            old = rpc('eth_getBlockByNumber', [hex(self.anchor['block']), False])
            if old['hash'] != self.anchor['block_hash']:
                self.entries.clear()
                self.anchor = None
                raise ValueError('capital origin: cached anchor changed')
        prefix = self.anchor['block'] if self.anchor is not None else -1
        pending = {}

        def read(method, args):
            end = None
            if method in ('eth_call', 'eth_getCode', 'eth_getBalance') and len(args)==2:
                pin = args[-1]
                if isinstance(pin, str) and pin.startswith('0x'):
                    end = int(pin, 16)
            elif method=='eth_getLogs':
                query = args[0]
                if query.get('address')==rec.USDC and query.get('topics', [])[:1]==[TRANSFER]:
                    end = int(query['toBlock'], 16)
            if end is None or end > height:
                return rpc(method, args)
            key = fingerprint([method, args])
            now = time.monotonic()
            entry = pending.get(key)
            if entry is None and end <= prefix:
                entry = self.entries.get(key)
            if entry is not None and 0 <= now-entry[0] < 60:
                pending[key] = entry
                return deepcopy(entry[1])
            # Timestamp precedes I/O: network delay cannot extend cache lifetime.
            result = rpc(method, args)
            pending[key] = (now, deepcopy(result))
            return result

        try:
            proof = source._collect(manager, operator, height, rows, intents, read,
                                    finalized=finalized, live_rpc=rpc)
        except BaseException:
            self.entries.clear()
            self.anchor = None
            raise
        self.entries = pending if len(pending) <= 4096 else {}
        self.anchor = {'block': height, 'block_hash': proof['block_hash']}
        return proof


class JournalSource:
    def __init__(self, path, *, rpc=None, funding_block=None, snapshot_cache=False):
        self.path=Path(path).absolute()
        self.rpc=rpc
        self.funding_block=FUNDING_BLOCK if funding_block is None else funding_block
        self._snapshot = _SnapshotReads() if snapshot_cache else None

    def verify(self, manager, operator, inv, value, *, finalized=True):
        require(inv['block']==value['block'] and inv['block_hash']==value['block_hash'], 'snapshot pin mismatch')
        proof=self.at(manager, operator, value['block'], finalized=finalized)
        require(proof['block_hash']==value['block_hash'], 'snapshot hash mismatch')
        require(_position_rows(inv['positions'])==proof['positions'], 'snapshot positions mismatch')
        raw={valuation.TOKENS[s]:int(a['free_raw']) for s,a in value['assets'].items()}
        require(raw==proof['balances'], 'snapshot balances mismatch')
        return proof

    def at(self, manager, operator, height, *, finalized=True):
        require(type(height) is int and height>=self.funding_block, 'invalid anchor')
        with closing(sqlite3.connect(self.path.as_uri()+'?mode=ro', uri=True)) as db:
            db.execute('PRAGMA query_only=ON')
            require(db.execute('PRAGMA query_only').fetchone()==(1,), 'read-only required')
            db.execute('BEGIN')
            require(db.execute('SELECT manager,operator FROM controller_identity').fetchall()==[(manager,operator)], 'journal identity')
            rows=db.execute('SELECT digest,nonce,ceiling,price,principal,confirmed,paid,success FROM orders ORDER BY nonce LIMIT 257').fetchall()
            require(1<=len(rows)<=256, 'order budget')
            intents=db.execute('SELECT digest,payload FROM controller_intents WHERE digest IS NOT NULL LIMIT 513').fetchall()
            require(len(intents)<=512 and len(dict(intents))==len(intents), 'intent identity')
            provider=service_provider.ServiceProvider(manager,operator,rpc=self.rpc)
            try:
                if self._snapshot is not None:
                    scope = fingerprint([str(self.path), manager, operator, self.funding_block,
                                         id(self.rpc), rows, intents])
                    return self._snapshot.collect(self, scope, height, provider._rpc,
                        manager, operator, rows, dict(intents), finalized)
                return self._collect(manager,operator,height,rows,dict(intents),provider._rpc,finalized=finalized)
            finally:
                provider.close()

    def _collect(self, manager, operator, height, rows, intents, rpc, *, finalized=True, live_rpc=None):
        # Bind every balance used by settlement to its first answer. A repeated
        # anchor read must not silently replace the balance accepted by _service.
        transport = rpc
        live_rpc = transport if live_rpc is None else live_rpc
        balance_evidence = {}

        def rpc(method, args):
            result = transport(method, args)
            if method == 'eth_getBalance' or (method == 'eth_call'
                    and args[0]['data'].startswith('0x70a08231')):
                key = fingerprint([method, args])
                if key in balance_evidence:
                    require(result == balance_evidence[key][2], 'balance evidence changed')
                else:
                    balance_evidence[key] = (method, deepcopy(args), deepcopy(result))
            return result

        require(rec.quantity(rpc('eth_chainId',[]))==8453, 'wrong chain')
        safe=rpc('eth_getBlockByNumber',['safe',False])
        safe_height=rec.quantity(safe['number'])
        require(not finalized or height<=safe_height, 'anchor above safe')
        if not finalized:
            require(height<=rec.quantity(rpc('eth_getBlockByNumber',['latest',False])['number']),
                    'anchor above latest')
        headers={}
        def header(h):
            if h not in headers:
                result=rpc('eth_getBlockByNumber',[hex(h),False])
                require(rec.quantity(result['number'])==h, 'wrong header')
                rec.hash32(result['hash'])
                headers[h]=result
            return headers[h]
        anchor=header(height)
        account='0x'+format(int(manager,16),'064x')
        def balance(h):
            return rec.view(rpc,rec.USDC,'balanceOf(address)',hex(h),(int(manager,16),))
        def transfers(receipt):
            found=[]
            seen=set()
            for log in receipt['logs']:
                require(log.get('removed') is False and all(log.get(k)==receipt[k] for k in
                    ('transactionHash','blockHash','blockNumber','transactionIndex')), 'log identity')
                index=rec.quantity(log['logIndex'])
                require(index not in seen, 'duplicate receipt log'); seen.add(index)
                topics=log['topics']
                if log['address']!=rec.USDC or not topics or topics[0]!=TRANSFER:
                    continue
                require(len(topics)==3, 'USDC transfer format')
                for t in topics[1:]: oc.as_address(int(rec.hash32(t),16))
                if account in topics[1:]:
                    oc.words(log['data'],1)
                    found.append(log)
            return found
        def receipt_for(digest, status=1):
            receipt=rpc('eth_getTransactionReceipt',[digest])
            require(isinstance(receipt,dict) and receipt['transactionHash']==digest
                    and status in (0,1) and rec.quantity(receipt['status'])==status, 'receipt status/missing')
            h=rec.quantity(receipt['blockNumber'])
            require(h<=min(height,safe_height) and receipt['blockHash']==header(h)['hash'], 'receipt canonicality')
            rec.hash32(digest)
            return receipt
        def key(log):
            return (log['transactionHash'],log['logIndex'])
        funding=rpc('eth_getLogs',[{'address':rec.USDC,'fromBlock':hex(self.funding_block),
            'toBlock':hex(self.funding_block),'topics':[TRANSFER,None,account]}])
        require(isinstance(funding,list) and len(funding)==1, 'exact initial funding required')
        root=receipt_for(funding[0]['transactionHash'])
        root_logs=transfers(root)
        require(root_logs==funding and root['blockNumber']==hex(self.funding_block)
            and root_logs[0]['topics'][2]==account and root_logs[0]['topics'][1]!=account
            and oc.words(root_logs[0]['data'],1)==[50_000_000]
            and balance(self.funding_block-1)==0 and balance(self.funding_block)==50_000_000,
            'funding must establish 50 USDC from zero')
        funding_fees=rec.actual_fees(root,hex(self.funding_block),rpc=rpc)
        expected={key(l):l for l in root_logs}
        budget=50_000_000; open_spends=[]; open_funding=[]; fees=[]; selected=[]; opens=0
        basis={}; returns=[]; price_fences=[]; transitions=[]; ledger_positions=[]; order_evidence={}
        unknown_burn = None
        for digest,nonce,ceiling,price,principal,confirmed,paid,success in rows:
            require(digest in intents and all(type(n) is int and n>=0 for n in (nonce,ceiling,price,principal)), 'invalid order')
            if confirmed is None:
                continue
            receipt=rpc('eth_getTransactionReceipt',['0x'+digest])
            require(isinstance(receipt,dict), 'confirmed receipt missing')
            if rec.quantity(receipt['blockNumber'])>height:
                continue
            receipt=receipt_for('0x'+digest, success)
            h=rec.quantity(receipt['blockNumber'])
            require(h>self.funding_block and nonce==len(selected), 'order sequence/status')
            require(header(h)['parentHash']==header(h-1)['hash'], 'parent mismatch')
            intent=json.loads(intents[digest]); m=intent['mandate']; saved=intent['transaction']
            tx=rpc('eth_getTransactionByHash',['0x'+digest])
            require(isinstance(tx,dict) and receipt.get('from')==operator and receipt.get('to')==manager
                and receipt.get('type')=='0x2' and tx.get('type')=='0x2'
                and tx.get('hash')=='0x'+digest and tx.get('from')==operator
                and tx.get('to')==manager and tx.get('input')==saved['data'] and tx.get('value')=='0x0'
                and tx.get('blockHash')==receipt['blockHash'] and tx.get('blockNumber')==receipt['blockNumber']
                and tx.get('transactionIndex')==receipt['transactionIndex'] and tx.get('accessList')==[]
                and rec.quantity(tx['chainId'])==8453 and rec.quantity(tx['nonce'])==nonce
                and m['manager']==manager and m['operator']==operator and m['chain_id']==8453
                and saved['nonce']==nonce and saved['to']==manager and saved['chainId']==8453
                and confirmed==rec.quantity(header(h)['timestamp']), 'transaction/journal mismatch')
            order_evidence[digest]=deepcopy([receipt,tx])
            actual=rec.actual_fees(receipt,hex(h),rpc=rpc)
            require(int(actual['paid_wei'])==paid and 0<paid<=ceiling and price>0
                and paid*price<=limits.CENT, 'fee accounting mismatch')
            require(sum(int(f['paid_wei']) for f in fees)+paid<=limits.GAS, 'total fee budget')
            logs=transfers(receipt)
            net=sum(oc.words(l['data'],1)[0]*((l['topics'][2]==account)-(l['topics'][1]==account)) for l in logs)
            require(balance(h)-balance(h-1)==net, 'block/transaction USDC mismatch')
            for l in logs:
                require(key(l) not in expected, 'duplicate order transfer')
                expected[key(l)]=l
            parent_positions=self._inventory(manager,header(h-1),rpc)['positions']
            rec._unchanged_positions(ledger_positions,parent_positions)
            post=self._inventory(manager,header(h),rpc)
            topup_actual=None
            if success == 0:
                require(receipt['logs']==[] and net==0, 'revert emitted logs or changed USDC')
                rec._unchanged_positions(parent_positions,post['positions'])
                for token in valuation.TOKENS.values():
                    def bal(block, token=token):
                        return (rec.quantity(rpc('eth_getBalance',[manager,block])) if token==oc.ZERO
                            else rec.view(rpc,token,'balanceOf(address)',block,(int(manager,16),)))
                    require(bal(hex(h))==bal(hex(h-1)), 'revert changed capital balance')
            elif m['action']=='OPEN':
                require(opens<2 and net<0 and -net<=principal<=40_000_000 and -net<=budget,
                    'only initial bounded OPENs')
                bounds=rec._approved_allocate(saved['data'],m['approved_leg'],m['expected_position'])
                target=[p for p in post['positions'] if p['salt']==m['expected_position']['salt']]
                rec._unchanged_positions(parent_positions,[p for p in post['positions'] if p not in target])
                require(len(target)==1 and target[0]['salt'] not in basis
                    and all(target[0][k]==m['expected_position'][k] for k in ('salt','pool_id','tick_lower','tick_upper'))
                    and target[0]['opened_at']==rec.quantity(header(h)['timestamp'])
                    and bounds[0]<=int(target[0]['liquidity'])<=bounds[1], 'OPEN liquidity/identity')
                rec._attributed_events(receipt,manager,m['approved_leg'],int(target[0]['liquidity']),net)
                open_funding.append(self._open_funding(receipt,manager,m['approved_leg'],target[0],-net))
                basis[target[0]['salt']]=open_funding[-1]['minted_usdc_raw']
                budget+=net; open_spends.append(-net); opens+=1
            elif m['action']=='TOPUP':
                import topup
                import topup_settlement

                require(principal==0 and 1<=opens<=2 and m['calldata']==saved['data'],
                    'TOPUP cannot enroll external principal or change signed calldata')
                candidate={'action':'TOPUP','calldata':saved['data'],'principal':0}
                plan=topup.decode(candidate,{'positions':m['prior_positions'],'block':h-1,
                    'block_hash':header(h-1)['hash']},manager,operator)
                topup.capital_bound(plan,budget)
                topup_actual=topup_settlement.reconstruct(m,receipt,manager,header(h),header(h-1),rpc,post)
                require(topup_actual['balances'][rec.USDC]-topup_actual['balances_before'][rec.USDC]==net,
                    'topup actual USDC mismatch')
                if 'actual_service' in intent:
                    require(intent['actual_service']==topup_actual,'saved topup actual mismatch')
                require(plan.salt in basis,'TOPUP incumbent basis missing')
                budget-=topup_actual['gross_usdc_debit_raw']
                basis[plan.salt]+=topup_actual['minted_usdc_raw']
            elif m['action']=='CLAIM':
                require(principal==0 and net>=0, 'CLAIM cannot spend principal')
                self._claim(receipt,m,saved['data'],manager,header(h),header(h-1),rpc,net)
            else:
                require(1<=opens<=2 and m['action']=='RECENTER' and capped_recenter.is_call(saved['data']), 'unsupported capital transition')
                inv={'positions':m['prior_positions'],'block':h-1,'block_hash':header(h-1)['hash']}
                candidate={'action':'RECENTER','calldata':saved['data'],'principal':0}
                plan=capped_recenter.decode(candidate,inv,manager,operator)
                projected_budget(plan,budget)  # Gross reservation precedes any burn credit.
                actual_service=self._service(receipt,m,manager,header(h),header(h-1),rpc,net,plan)
                if 'actual_service' in intent:
                    require(intent['actual_service']==actual_service, 'saved actual outcome mismatch')
                import capital_return
                try:
                    result=capital_return.confirmed(receipt,plan,m,manager,header(h-1),rpc,basis[plan.salt],actual_service)
                except capital_return.BurnPriceUnknown as exc:
                    # No proof/budget escapes this path. First recheck ALL evidence;
                    # inconsistent/transient reads must never latch a durable review.
                    unknown_burn = exc
                    price_fences.append(exc.price_fence)
                else:
                    budget+=result['credited_principal_raw']-result['actual_debit_raw']
                    basis[plan.salt]=result['minted_usdc_raw']
                    returns.append(result)
                    price_fences.append(result['price_fence'])
            ledger_positions=post['positions']
            transitions.append({'digest':digest,'action':m['action'],'usdc_net_raw':net})
            if topup_actual is not None:
                transitions[-1]['actual_service']=topup_actual
            if success == 0:
                transitions[-1]['success'] = False
            fees.append(actual); selected.append(digest)
        require(1<=opens<=2 and budget>=0 and budget+sum(basis.values())<=50_000_000,
                'invalid documented USDC ledger')
        actual_logs={}
        require(height-self.funding_block<=10_000_000, 'bounded history window exceeded')
        for start in range(self.funding_block,height+1,49000):
            end=min(start+48999,height)
            for topics in ([TRANSFER,account],[TRANSFER,None,account]):
                logs=rpc('eth_getLogs',[{'address':rec.USDC,'fromBlock':hex(start),'toBlock':hex(end),'topics':topics}])
                require(isinstance(logs,list) and len(logs)<=256, 'transfer query budget')
                for log in logs:
                    k=key(log)
                    require(k in expected and log==expected[k] and start<=rec.quantity(log['blockNumber'])<=end,
                        'unattributed USDC flow or log mismatch')
                    require(k not in actual_logs or actual_logs[k]==log,'conflicting transfer')
                    actual_logs[k]=log
        require(actual_logs==expected, 'incomplete USDC transfer history')
        for fence in price_fences:
            require(rpc('eth_getLogs',[fence['query']])==fence['logs'], 'burn price fence changed')
        snapshot=self._inventory(manager,anchor,rpc)
        rec._unchanged_positions(ledger_positions,snapshot['positions'])
        balances={}
        for token in valuation.TOKENS.values():
            balances[token]=(rec.quantity(rpc('eth_getBalance',[manager,hex(height)])) if token==oc.ZERO
                else rec.view(rpc,token,'balanceOf(address)',hex(height),(int(manager,16),)))
        require(unknown_burn is not None or balances[rec.USDC]>=budget, 'documented USDC no longer present')
        for h,old in headers.items():
            require(rpc('eth_getBlockByNumber',[hex(h),False])==old, 'header changed during proof')
        require(rec.quantity(rpc('eth_getBlockByNumber',['safe',False])['number'])>=min(height,safe_height), 'safe regression')
        require(rpc('eth_getTransactionReceipt',[root['transactionHash']])==root, 'funding receipt changed')
        for digest in selected:
            again=rpc('eth_getTransactionReceipt',['0x'+digest])
            require([again,rpc('eth_getTransactionByHash',['0x'+digest])]==order_evidence[digest],
                'receipt/transaction evidence changed')
            require(transfers(again)==[l for l in expected.values() if l['transactionHash']=='0x'+digest],
                'receipt transfer evidence changed')
        if unknown_burn is not None:
            # Durable review needs fresh corroboration, not another cache hit.
            # Include settlement parent/post balances even below the final anchor.
            for method, args, expected_balance in balance_evidence.values():
                require(live_rpc(method, args) == expected_balance, 'balance evidence changed')
            raise unknown_burn
        return {'schema':'documented-idle-USDC-v2','block':height,'block_hash':anchor['hash'],
                'controlled_usdc_raw':budget,'balances':balances,'positions':_position_rows(snapshot['positions']),
                'open_actual_usdc_raw':open_spends,'actual_network_fees':fees,
                'funding_network_fees':funding_fees,'open_funding':open_funding,
                'principal_basis_raw':basis,'confirmed_returns':returns,'transitions':transitions,
                'evidence_sha256':fingerprint([root,selected,expected and list(expected.values())])}

    @staticmethod
    def _open_funding(receipt, manager, leg, position, debit):
        source=0 if leg['zero_for_one'] else 1
        currencies=(position['currency0'],position['currency1'])
        require(currencies[source]==rec.USDC, 'OPEN needs documented USDC input')
        account='0x'+format(int(manager,16),'064x')
        pool='0x'+format(int(inventory.POOL_MANAGER,16),'064x')
        for log in receipt['logs']:
            if log['address'] in currencies and log['topics'][0]==TRANSFER and account in log['topics'][1:]:
                require(log['topics'][1:] in ([pool,account],[account,pool]), 'OPEN unattributed transfer')
        signature='0x'+oc.digest(b'Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)')
        swaps=[oc.words(l['data'],6) for l in receipt['logs'] if l['address']==inventory.POOL_MANAGER
            and l['topics']==[signature,leg['pool_id'],'0x'+format(int(manager,16),'064x')]]
        require(len(swaps)==1, 'OPEN swap evidence missing')
        swap=swaps[0]
        minted=decision._amounts(int(position['liquidity']),position['tick_lower'],position['tick_upper'],swap[2])
        output=inventory.narrow_signed(swap[1-source],128)
        require(output>=minted[1-source] and all(n<=leg[k] for n,k in zip(minted,('amount0_desired','amount1_desired')))
            and debit==leg['swap_amount_in']+minted[source], 'OPEN preexisting assets or unexplained spending')
        symbol=next(s for s,a in valuation.TOKENS.items() if a==currencies[1-source])
        return {'volatile_symbol':symbol,'swap_input_usdc_raw':leg['swap_amount_in'],
                'swap_output_raw':output,'minted_volatile_raw':minted[1-source],
                'minted_usdc_raw':minted[source],'preexisting_volatile_needed_raw':0}

    @staticmethod
    def _inventory(manager,head,rpc):
        def pinned(method,args):
            return head if method=='eth_getBlockByNumber' and args==['safe',False] else rpc(method,args)
        return inventory.collect(manager,rpc=pinned)

    def _claim(self, receipt, m, calldata, manager, head, parent, rpc, net):
        prior=m['prior_positions']; outcome=m['expected_service']
        salt='0x'+calldata[10:74]
        require(calldata==service_provider.data('claimFees(bytes32)',int(salt,16))
                and calldata==m['calldata'], 'noncanonical CLAIM')
        rec._unchanged_positions(prior,self._inventory(manager,parent,rpc)['positions'])
        rec._unchanged_positions(prior,self._inventory(manager,head,rpc)['positions'])
        rec._unchanged_positions(prior,outcome['positions'])
        old=next(p for p in prior if p['salt']==salt)
        deltas={}
        for token in valuation.TOKENS.values():
            def bal(block, token=token):
                return (rec.quantity(rpc('eth_getBalance',[manager,block])) if token==oc.ZERO
                    else rec.view(rpc,token,'balanceOf(address)',block,(int(manager,16),)))
            before,after=bal(parent['number']),bal(head['number'])
            require(before==int(outcome['balances_before'][token]), 'CLAIM predecessor balance')
            delta=after-before
            require(delta>=0 and (token in (old['currency0'],old['currency1']) or delta==0),
                    'CLAIM unrelated asset or principal debit')
            require(after>=int(outcome['balances'][token]) and
                    (token==rec.USDC or after==int(outcome['balances'][token])), 'CLAIM outcome balance')
            deltas[token]=delta
        require(deltas[rec.USDC]==net, 'CLAIM transfer/balance mismatch')
        service_reconciliation._events(receipt,manager,old,old,'CLAIM',net,balance_deltas=deltas)

    def _service(self, receipt, m, manager, head, parent, rpc, net, plan):
        import capped_settlement
        require(list(plan.params)==m['expected_service']['swap_params']
            and m['calldata']==capped_recenter.call(plan)['data'],
            'settlement parameters not bound to calldata')
        result=capped_settlement.reconstruct(m,receipt,manager,head,parent,rpc,
            self._inventory(manager,head,rpc))
        require(result['balances'][rec.USDC]-result['balances_before'][rec.USDC]==net,
                'actual capital USDC mismatch')
        return result
