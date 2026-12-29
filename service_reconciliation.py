"""Maintenance settlement within reconciliation's existing safe/reorg/fee fence.

Complete parent and post inventories, tx-scoped v4 modifications, bounded swaps and
USDC net transfers are required. ETH end-of-block balance is bounded too; these
public RPC proofs remain subject to the same block-level interference limitation
as OPEN, not private trace proof. Never broadcasts or settles by itself.
"""

from copy import deepcopy

import inventory
import oracle_check as oc
import reconciliation as rec


def _events(receipt, manager, prior, expected, action, delta, swap_params=None, balance_deltas=None, protocol_fee=0):
    modify = "0x" + oc.digest(
        b"ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)"
    )
    swap = "0x" + oc.digest(
        b"Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)"
    )
    transfer = "0x" + oc.digest(b"Transfer(address,address,uint256)")
    account = "0x" + format(int(manager, 16), "064x")
    changes, indices, net = [], set(), 0
    token_net = {a: 0 for a in (prior["currency0"], prior["currency1"]) if a != oc.ZERO}
    order = []
    for log in receipt["logs"]:
        if log.get("removed") is not False or any(
            log.get(k) != receipt[k]
            for k in ("transactionHash", "blockHash", "blockNumber", "transactionIndex")
        ):
            raise ValueError("service log identity mismatch")
        index = rec.quantity(log["logIndex"])
        if index in indices or (indices and index <= max(indices)):
            raise ValueError("duplicate service log index")
        indices.add(index)
        topics = log["topics"]
        if not topics:
            raise ValueError("missing service event topics")
        for t in topics:
            rec.hash32(t)
        if log["address"] == inventory.POOL_MANAGER and topics[0] in (modify, swap):
            if len(topics) != 3:
                raise ValueError("invalid pool event topics")
            if topics[2] == account:
                if topics[1] != prior["pool_id"] or (topics[0] == swap and not swap_params):
                    raise ValueError("unexpected service swap/pool")
                order.append("swap" if topics[0] == swap else "modify")
                if topics[0] == swap:
                    continue
                words = oc.words(log["data"], 4)
                changes.append(
                    (
                        inventory.narrow_signed(words[0], 24),
                        inventory.narrow_signed(words[1], 24),
                        oc.signed(words[2]),
                        words[3],
                    )
                )
        if (swap_params or action == 'CLAIM') and log["address"] in token_net and topics[0] == transfer:
            if len(topics) != 3:
                raise ValueError("invalid swap token transfer")
            for t in topics[1:]:
                oc.as_address(int(t, 16))
            pool_account = "0x" + format(int(inventory.POOL_MANAGER, 16), "064x")
            if account in topics[1:] and (topics[1:] not in ([pool_account, account], [account, pool_account])
                    or (action == 'CLAIM' and topics[1:] != [pool_account, account])):
                raise ValueError("unattributed recenter/claim transfer")
            amount = oc.words(log["data"], 1)[0]
            token_net[log["address"]] += amount * ((topics[2] == account) - (topics[1] == account))
        if log["address"] == rec.USDC and topics[0] == transfer:
            if len(topics) != 3:
                raise ValueError("invalid service transfer")
            for t in topics[1:]:
                oc.as_address(int(t, 16))
            amount = oc.words(log["data"], 1)[0]
            if action == "CLAIM" and account in topics[1:]:
                pool_account = "0x" + format(int(inventory.POOL_MANAGER, 16), "064x")
                if topics[1:] not in ([pool_account, account], [account, pool_account]):
                    raise ValueError("unattributed claim transfer")
            net += amount * ((topics[2] == account) - (topics[1] == account))
    salt = int(prior["salt"], 16)
    wanted = [(prior["tick_lower"], prior["tick_upper"], 0, salt)]
    if action == "RECENTER":
        wanted = [
            (prior["tick_lower"], prior["tick_upper"], -int(prior["liquidity"]), salt),
            (
                expected["tick_lower"],
                expected["tick_upper"],
                int(expected["liquidity"]),
                salt,
            ),
        ]
    if swap_params:
        import recenter_swap

        _, sqrt, _ = recenter_swap.swap_event(receipt["logs"], manager, prior, swap_params,
                                              protocol_fee=protocol_fee)
        if len(swap_params) == 9:
            import decision

            mint = decision._amounts(int(expected["liquidity"]), *swap_params[:2], sqrt)
            if any(n > c for n, c in zip(mint, swap_params[6:8])):
                raise ValueError("capped settlement mint debit exceeded")
        if balance_deltas is None or order != ["modify", "swap", "modify"] or any(
            token_net[a] != balance_deltas[a] for a in token_net
        ):
            raise ValueError("recenter swap attribution failed")
    if action == 'CLAIM' and balance_deltas is not None and any(
        token_net[a] != balance_deltas[a] or token_net[a] < 0 for a in token_net
    ):
        raise ValueError('claim token attribution failed')
    if changes != wanted or net != delta:
        raise ValueError("service event attribution failed")


def verify(
    journal, *, digest, nonce, tx_hash, sender, manager, calldata, approved, rpc
):
    if digest != rec.hash32(tx_hash)[2:] or calldata != approved["calldata"]:
        raise ValueError("service settlement not bound to admitted signed bytes")
    prior = deepcopy(approved["prior_positions"])
    outcome = deepcopy(approved["expected_service"])
    if not 1 <= len(prior) == len(outcome["positions"]) <= 2:
        raise ValueError("complete serviced portfolio required")
    salt = (approved['allocation_display']['salt'] if approved['action']=='TOPUP'
            else "0x" + approved["calldata"][10:74])
    old_target = next(r for r in prior if r["salt"] == salt)

    actual_service = []

    def check(snapshot, delta, receipt, head, parent):
        if approved['action']=='TOPUP':
            import topup_settlement

            actual_service.append(topup_settlement.reconstruct(approved,receipt,manager,head,parent,rpc,snapshot))
            return
        import capped_recenter
        if capped_recenter.is_call(calldata):
            import capped_settlement
            actual_service.append(capped_settlement.reconstruct(
                approved,receipt,manager,head,parent,rpc,snapshot))
            return
        refresh = approved.get("service_refresh")
        if outcome.get("swap_params") and refresh:
            anchor = rpc("eth_getBlockByNumber", [refresh["block"], False])
            if (anchor is None or anchor.get("hash") != refresh["block_hash"]
                    or anchor.get("number") != refresh["block"]
                    or rec.quantity(refresh["block"]) > rec.quantity(parent["number"])):
                raise ValueError("service refresh anchor not canonical before receipt")
        def parent_rpc(method, params):
            if method == "eth_getBlockByNumber" and params == ["safe", False]:
                return parent
            return rpc(method, params)

        rec._unchanged_positions(
            prior, inventory.collect(manager, rpc=parent_rpc)["positions"]
        )
        expected = deepcopy(outcome["positions"])
        if approved["action"] == "RECENTER":
            target = next(r for r in expected if r["salt"] == salt)
            if target["opened_at"] != old_target["opened_at"]:
                raise ValueError("recenter changed opening time")
        rec._unchanged_positions(expected, snapshot["positions"])
        balance_deltas = {}
        for asset, balance in outcome["balances"].items():
            def balance_at(block, asset=asset):
                return (
                    rec.quantity(rpc("eth_getBalance", [manager, block]))
                    if asset == oc.ZERO
                    else rec.view(rpc, asset, "balanceOf(address)", block, (int(manager, 16),))
                )

            claim = approved["action"] == "CLAIM"
            before = balance_at(parent["number"]) if claim or outcome.get("swap_params") else None
            if before is not None and before != outcome["balances_before"][asset]:
                raise ValueError("claim pre-balance changed")
            actual = balance_at(head["number"])
            if before is not None:
                balance_deltas[asset] = actual - before
            # Only USDC excess has transaction-scoped transfer evidence below.
            # Native end-of-block growth alone cannot distinguish a donation.
            if actual < balance or (
                actual != balance and not (claim and asset == rec.USDC)
            ):
                raise ValueError("servicing asset balance mismatch")
        _events(receipt, manager, old_target, next(r for r in expected if r["salt"] == salt),
                approved["action"], delta, outcome.get("swap_params"),
                balance_deltas if claim or outcome.get("swap_params") else None,
                protocol_fee=outcome.get('swap_protocol_fee',0))

    result = rec._verify(
        journal,
        digest=digest,
        nonce=nonce,
        tx_hash=tx_hash,
        sender=sender,
        manager=manager,
        calldata=calldata,
        expected_positions=prior,
        expected_usdc_delta=0,
        rpc=rpc,
        poststate_check=check,
    )
    if actual_service:
        result['actual_service'] = actual_service[0]
    return result
