"""Offline GoalSafe signer integration API (no transport or account discovery).

sign_transaction(transaction, *, approved_transaction, expected_sender, manager,
                 operation, key_fd, passphrase_fd) -> dict
validate_signed_transaction(raw_transaction, *, approved_transaction,
                            expected_sender, manager, operation) -> same dict

Transactions require exactly: type=2, chainId=8453, nonce, gasLimit,
maxFeePerGas, maxPriorityFeePerGas, to, value=0, data, accessList=[].
Quantities are Python ints, never bool/float/hex strings. Nonce is <2**53
(ethers safe integer bound); gasLimit <2**64; fee fields <2**256. Calldata is
at most 65536 bytes, canonical ABI (no suffix/ambiguous encoding). Input PEM is
1..16384 bytes; passphrase 1..1024 bytes. Validation failures raise ValueError
with redacted diagnostics; subprocess time limit is 20 seconds.
Policy is independently
approved by the caller, NOT copied from an untrusted transaction by an integration.
Operation is allocate, claimFees, recenter, or guarded moveLiquidity. Identities must be
independently authenticated public addresses. Comparison is byte exact for data.

Caller opens encrypted PKCS8 PEM and passphrase descriptors, passes them with
pass_fds, and retains ownership/closure. Adapter never opens a key/unlock path.
Passphrase bytes are UTF-8, no newline trimming. Use dedicated pipe/read-only FDs
>=3 with EOF, positioned at start. Descriptors are consumed once; never retry the
same descriptors. Parent must prevent concurrent readers. No CLI secret arguments,
environment secrets, wallet loading, network, broadcast, or installation.

Returns raw_transaction (sensitive broadcast capability), transaction_hash, sender.
Do not log/persist raw bytes by default. Local validation does NOT authorize a live
signature, establish manager identity, simulate, quote gas, reserve nonce, enforce
budget, or authorize broadcast. Integrator must gate all of those independently.
Only no-swap recenter is accepted, matching maintenance.py. Allocate permits its
ABI swap fields, but requires caller-approved exact calldata and nonempty legs.

Uses project-local ethers for signing and viem for independent
transaction parsing and sender recovery; no wallet env helper is loaded. Requires
Node and those existing dependencies. Decrypted material is process-local; JS and
OpenSSL may retain copies despite best-effort buffer wiping. Process isolation is
not a secure enclave. This module has no automatic execution entrypoint.

bounded portfolio addition: inspect_unsigned_move performs PUBLIC STRUCTURAL INSPECTION ONLY.
It returns execution_authorized=False/inclusion=UNPROVEN, not signer approval.
validate_unsigned_move always rejects admission: inclusion proof is unavailable.
moveLiquidity crosses signing only with a complete bounded_move_v1 policy,
independently checked in Python/Node, bound to canonical calldata and the exact
approved envelope. No-swap, relabeling, wrong pool/salt, uncapped debits and flags
remain rejected. Inclusion prices and Base L1/FX fees are estimates as for OPEN;
this local policy is not a proof of future valuations or RPC honesty.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

_FIELDS = {
    "type",
    "chainId",
    "nonce",
    "gasLimit",
    "maxFeePerGas",
    "maxPriorityFeePerGas",
    "to",
    "value",
    "data",
    "accessList",
}
_QUANTITIES = _FIELDS - {"to", "data", "accessList"}


def _wire(transaction):
    if not isinstance(transaction, dict) or set(transaction) != _FIELDS:
        raise ValueError("exact EIP1559 fields required")
    result = transaction.copy()
    for key in _QUANTITIES:
        if type(result[key]) is not int or result[key] < 0:
            raise ValueError("unsigned integer required")
        result[key] = str(result[key])
    return result


def _run(payload, fds=()):
    node = shutil.which("node")
    if node is None:
        raise ValueError("offline signing dependency unavailable")
    try:
        completed = subprocess.run(
            [node, str(Path(__file__).with_suffix(".cjs"))],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=False,
            pass_fds=fds,
            timeout=20,
            env={"PATH": os.defpath, "HOME": str(Path.home()),
                 "NODE_OPTIONS": "--v8-pool-size=1 --max-old-space-size=64"},
        )
        if completed.returncode:
            raise ValueError("offline signing or validation rejected")
        return json.loads(completed.stdout)
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        raise ValueError("offline signing or validation failed") from None


def _policy(approved_transaction, expected_sender, manager, operation):
    return {
        "approved": _wire(approved_transaction),
        "expected_sender": expected_sender,
        "manager": manager,
        "operation": operation,
    }


_MOVE_SELECTOR = "0xf959740c"


def _fence_move(operation, *transactions):
    if operation == "moveLiquidity" or any(
        isinstance(tx, dict)
        and isinstance(tx.get("data"), str)
        and tx["data"][:10].lower() == _MOVE_SELECTOR
        for tx in transactions
    ):
        raise ValueError("CAPPED_RECENTER_INCLUSION_ENVELOPE_UNPROVEN")


def validate_signing_policy(transaction, *, approved_transaction=None, expected_sender=None,
                            manager=None, operation=None, bounded_move=None,
                            action=None, topup=None):
    """Public dual-language check before consuming an adapter or opening keys.

    TOPUP must carry action='TOPUP', operation='allocate' and the independent
    bounded_topup.policy certificate. OPEN/legacy policy is never its fallback.
    Caller must propagate the authenticated action; allocate alone cannot reveal
    whether an on-chain salt already exists without independently read state.
    """
    if action == 'TOPUP' or topup is not None:
        if action != 'TOPUP' or operation != 'allocate' or topup is None or bounded_move is not None:
            raise ValueError('TOPUP requires its own bounded signing policy')
        import bounded_topup

        expected = bounded_topup.validate(transaction, approved_transaction, manager, expected_sender, topup)
        result = _run(dict(mode='check_topup', transaction=_wire(transaction), action=action,
                           topup=topup, **_policy(approved_transaction, expected_sender, manager, operation)))
        if (type(result) is not dict or set(result) != set(expected)
                or any(type(result[k]) is not type(v) or result[k] != v for k,v in expected.items())):
            raise ValueError('TOPUP validation receipt mismatch')
        return result
    if action is not None and operation not in {'OPEN':('allocate',), 'CLAIM':('claimFees',),
                                               'RECENTER':('recenter','moveLiquidity')}.get(action, ()):
        raise ValueError('action/operation mismatch')
    moving = operation == 'moveLiquidity' or any(
        isinstance(t, dict) and isinstance(t.get('data'), str)
        and t['data'][:10].lower() == _MOVE_SELECTOR
        for t in (transaction, approved_transaction))
    if not moving:
        if bounded_move is not None:
            raise ValueError('bounded policy on a legacy operation')
        return None
    if operation != 'moveLiquidity' or bounded_move is None:
        _fence_move(operation, transaction, approved_transaction)
    import bounded_signing

    expected = bounded_signing.validate(transaction, approved_transaction,
        manager, expected_sender, bounded_move)
    policy = _policy(approved_transaction, expected_sender, manager, operation)
    result = _run(dict(mode='check_bounded', transaction=_wire(transaction),
                       bounded_move=bounded_move, **policy))
    if result != expected or any(type(result[k]) is not type(v) for k,v in expected.items()):
        raise ValueError('bounded signing validation mismatch')
    return result


def inspect_unsigned_move(transaction, *, approved_transaction, expected_sender,
                          manager, intent, snapshot):
    """Public structural inspection ONLY; never admission, signature or live proof.

    Intent and snapshot must come from independent trusted callers, never AI flags.
    Supplied snapshot consistency is checked offline, not fetched/authenticated here.
    All structurally valid results retain execution_authorized=False.
    """
    import unsigned_checks

    unsigned_checks.validate(transaction, approved_transaction, intent, snapshot,
                             manager, expected_sender)
    return _run(dict(mode="inspect_move", transaction=_wire(transaction),
                     **_policy(approved_transaction, expected_sender, manager,
                               "moveLiquidity"), intent=intent, snapshot=snapshot))


def validate_controller_move(transaction, *, approved_transaction, expected_sender,
                             manager, intent, snapshot):
    """Validate the public exact call in Python and Node, never grant funds access."""
    import unsigned_checks

    unsigned_checks.validate(transaction, approved_transaction, intent, snapshot,
                             manager, expected_sender)
    unsigned_checks.min_out(intent)
    result = _run(dict(mode='validate_move', transaction=_wire(transaction),
        **_policy(approved_transaction, expected_sender, manager, 'moveLiquidity'),
        intent=intent, snapshot=snapshot))
    expected = {'structurally_valid': True, 'execution_authorized': False,
        'inclusion': 'UNPROVEN', 'blocker': 'CAPPED_RECENTER_INCLUSION_ENVELOPE_UNPROVEN',
        'calldata_hash': intent['calldata_hash'], 'validation': 'controller_move_v1',
        'block_hash': snapshot['block_hash'], 'expires_at': intent['expires_at']}
    if (type(result) is not dict or set(result) != set(expected)
            or any(type(result[k]) is not type(v) or result[k] != v for k,v in expected.items())):
        raise ValueError('move validation receipt mismatch')
    return result


def validate_unsigned_move(transaction, *, approved_transaction, expected_sender,
                           manager, intent, snapshot):
    """Admission attempt: always fails until an independent inclusion proof exists."""
    return _run(dict(mode="admit_move", transaction=_wire(transaction),
                     **_policy(approved_transaction, expected_sender, manager,
                               "moveLiquidity"), intent=intent, snapshot=snapshot))


def sign_transaction(
    transaction,
    *,
    approved_transaction,
    expected_sender,
    manager,
    operation,
    key_fd,
    passphrase_fd,
    bounded_move=None,
    action=None,
    topup=None,
):
    validate_signing_policy(transaction, approved_transaction=approved_transaction,
        expected_sender=expected_sender, manager=manager, operation=operation, bounded_move=bounded_move,
        action=action, topup=topup)
    if (
        type(key_fd) is not int
        or type(passphrase_fd) is not int
        or min(key_fd, passphrase_fd) < 3
        or key_fd == passphrase_fd
    ):
        raise ValueError("two distinct inherited descriptors >=3 required")
    policy = _policy(approved_transaction, expected_sender, manager, operation)
    if bounded_move is not None:
        policy["bounded_move"] = bounded_move
    if action is not None:
        policy['action'] = action
    if topup is not None:
        policy['topup'] = topup
    return _run(
        dict(
            mode="sign",
            transaction=_wire(transaction),
            **policy,
            key_fd=key_fd,
            passphrase_fd=passphrase_fd,
        ),
        (key_fd, passphrase_fd),
    )


def validate_signed_transaction(
    raw_transaction, *, approved_transaction, expected_sender, manager, operation, bounded_move=None,
    action=None, topup=None
):
    validate_signing_policy(approved_transaction, approved_transaction=approved_transaction,
        expected_sender=expected_sender, manager=manager, operation=operation, bounded_move=bounded_move,
        action=action, topup=topup)
    policy = _policy(approved_transaction, expected_sender, manager, operation)
    if bounded_move is not None:
        policy["bounded_move"] = bounded_move
    if action is not None:
        policy['action'] = action
    if topup is not None:
        policy['topup'] = topup
    return _run(dict(mode="verify", raw_transaction=raw_transaction, **policy))
