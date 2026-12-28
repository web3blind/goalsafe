"""Read-only Base Volatile manager inspection; JSON on stdout, no files or keys.

Usage: python manager_read.py [--manager PUBLIC_ADDRESS]
Without a manager, inspect the official implementation as a deliberate negative
control, NOT a personal manager. Account identities are never included in output.
Source/ABI: oracle_check.SOURCE_ROOT and operator/source-map/566-VolatileLPManager.ts.
"""

import argparse
import json

import requests

import oracle_check as oc


def collect(manager=None, *, operator=None):
    # Validate explicit inputs before fetching anything; never discover user accounts.
    if manager is not None:
        manager = oc.address(manager)
    if operator is not None:
        operator = oc.address(operator)
        if manager is None or operator == oc.ZERO:
            raise ValueError("operator requires explicit manager and nonzero address")
    deployment, provenance = oc.get_official_deployment()
    if int(oc.rpc("eth_chainId", []), 16) != 8453:
        raise ValueError("wrong RPC chain")
    head = oc.block_snapshot()
    block = head["number"]
    implementation = oc.address(deployment["volatileImpl"])
    target = manager or implementation
    code = oc.rpc("eth_getCode", [target, block])
    report = {
        "chain_id": 8453,
        "block": int(block, 16),
        "block_hash": head["hash"],
        "read_only": True,
        "live_authorized": False,
        "identities_redacted": True,
        "mode": "explicit_public_manager"
        if manager
        else "official_implementation_negative_control",
        "provenance": provenance,
        "status": "blocked",
        "reasons": [],
    }
    report["limitations"] = [
        "Exact EIP-1167 target match is not factory creation-event proof or a source audit.",
        "Snapshot only, spot guard only; no range, swap, liquidity or exit simulation.",
        "ERC721 approval-for-all mappings cannot be fully enumerated with view reads.",
        "Permissions describe pinned source semantics; owner may change oracle or operators.",
        "No personal manager inferred, no wallet, signatures, transactions, MCP or file writes.",
    ]
    if target == implementation:
        report["reasons"].append("implementation_is_not_manager")
        report["target_code_present"] = code != "0x"
    elif code == "0x":
        report["reasons"].append("no_manager_bytecode")
    elif code.lower() != clone_code(implementation):
        report["reasons"].append("not_exact_official_volatile_clone")
    else:
        report["clone"] = {
            "exact_official_implementation_target": True,
            "factory_origin": "unknown_no_creation_event_proof",
            "bytecode_keccak256": "0x" + oc.digest(bytes.fromhex(code[2:])),
        }
        try:
            inspect_manager(
                target, deployment, block, int(head["timestamp"], 16), operator, report
            )
        except (ValueError, requests.RequestException):
            # RPC errors may echo account identities: never serialize raw exceptions.
            report["reasons"].append("view_or_abi_read_failed")
        if not report["reasons"]:
            report["status"] = "snapshot_checks_pass"
    if oc.rpc("eth_getBlockByNumber", [block, False])["hash"] != head["hash"]:
        raise ValueError("snapshot block changed")
    return report


def clone_code(implementation):
    return (
        "0x363d3d373d3d3d363d73"
        + oc.address(implementation)[2:]
        + "5af43d82803e903d91602b57fd5bf3"
    )


def boolean(n):
    if n not in (0, 1):
        raise ValueError("noncanonical ABI boolean")
    return bool(n)


def inspect_manager(target, deployment, block, now, operator, report):
    reasons = report["reasons"]
    # Metadata cannot substitute for bytecode/source correspondence; retain that limitation.
    for key in ("volatileImpl", "factory", "oracle"):
        if oc.rpc("eth_getCode", [oc.address(deployment[key]), block]) == "0x":
            reasons.append("missing_official_" + key + "_code")
    allowed = boolean(
        read(
            deployment["factory"],
            "isImplementation(address)",
            block,
            [int(deployment["volatileImpl"], 16)],
        )[0]
    )
    report["clone"]["factory_currently_allows_implementation"] = allowed
    if not allowed:
        reasons.append("factory_implementation_not_allowlisted")
    for signature in ("MAX_POOLS()", "ORACLE_TYPE()", "PROTOCOL_FEE_BPS()"):
        if read(target, signature, block) != read(
            deployment["volatileImpl"], signature, block
        ):
            reasons.append("implementation_constant_mismatch")
    pool_manager = oc.as_address(read(target, "POOL_MANAGER()", block)[0])
    oracle = oc.as_address(read(target, "priceOracle()", block)[0])
    report["wiring"] = {
        "official_pool_manager": pool_manager == oc.address(deployment["poolManager"]),
        "official_oracle": oracle == oc.address(deployment["oracle"]),
    }
    if not all(report["wiring"].values()):
        reasons.append("manager_wiring_mismatch")
        return
    if oc.as_address(oc.read(oracle, "POOL_MANAGER()", block)[0]) != pool_manager:
        reasons.append("oracle_pool_manager_mismatch")
        return
    report["permissions"] = permissions(target, block, operator)
    if not report["permissions"]["operator_list_consistent"]:
        reasons.append("operator_list_inconsistent")
    if report["permissions"]["nft_token_approval_present"]:
        reasons.append("ownership_transfer_approval_present")
    if report["permissions"]["candidate_erc721_approved_for_all"]:
        reasons.append("candidate_can_transfer_ownership")
    if report["permissions"]["operators_with_ownership_transfer_approval"]:
        reasons.append("operator_can_transfer_ownership")
    max_pools = read(target, "MAX_POOLS()", block)[0]
    count = read(target, "poolCount()", block)[0]
    if not 1 <= count <= max_pools <= 32:
        reasons.append("invalid_pool_count")
        return
    report["pool_count"] = count
    seq = oc.as_address(oc.read(oracle, "sequencerUptimeFeed()", block)[0])
    seq_ok = True
    if seq != oc.ZERO:
        r = oc.read(seq, "latestRoundData()", block, count=5)
        grace = oc.read(oracle, "sequencerGracePeriod()", block)[0]
        seq_ok = oc.assess_sequencer(oc.signed(r[1]), r[2], now, grace)
    report["sequencer"] = {"gate_skipped": seq == oc.ZERO, "passes": seq_ok}
    report["pools"] = []
    seen = set()
    for i in range(count):
        row = inspect_pool(target, oracle, block, now, i, seq_ok)
        if row["pool_id"] in seen:
            reasons.append("duplicate_pool")
        seen.add(row["pool_id"])
        report["pools"].append(row)
        if not row["oracle_spot_passes"]:
            reasons.append("pool_oracle_guard_blocked")


def permissions(target, block, operator):
    token = read(target, "TOKEN_ID()", block)[0]
    owner = oc.as_address(read(target, "ownerOf(uint256)", block, [token])[0])
    if owner == oc.ZERO:
        raise ValueError("missing owner")
    approved = oc.as_address(read(target, "getApproved(uint256)", block, [token])[0])
    count = read(target, "operatorCount()", block)[0]
    # A hostile/unexpected contract must not cause unbounded requests.
    if count > 128:
        raise ValueError("operator enumeration limit exceeded")
    operators = []
    transfer_approvals = 0
    consistent = True
    for i in range(count):
        op = oc.as_address(read(target, "operatorList(uint256)", block, [i])[0])
        consistent &= op != oc.ZERO and op not in operators
        consistent &= boolean(
            read(target, "operators(address)", block, [int(op, 16)])[0]
        )
        transfer_approvals += boolean(
            read(
                target,
                "isApprovedForAll(address,address)",
                block,
                [int(owner, 16), int(op, 16)],
            )[0]
        )
        operators.append(op)
    candidate_owner = candidate_operator = candidate_approval = None
    if operator is not None:
        candidate_owner = operator == owner
        candidate_operator = boolean(
            read(target, "operators(address)", block, [int(operator, 16)])[0]
        )
        candidate_approval = boolean(
            read(
                target,
                "isApprovedForAll(address,address)",
                block,
                [int(owner, 16), int(operator, 16)],
            )[0]
        )
        consistent &= candidate_operator == (operator in operators)
    return {
        "owner_present": True,
        "operator_count": count,
        "operator_list_consistent": bool(consistent),
        "operators_with_ownership_transfer_approval": transfer_approvals,
        "nft_token_approval_present": approved != oc.ZERO,
        "candidate_is_owner": candidate_owner,
        "candidate_is_operator": candidate_operator,
        "candidate_erc721_approved_for_all": candidate_approval,
        "candidate_can_operate": None
        if operator is None
        else candidate_owner or candidate_operator,
        "candidate_can_withdraw": candidate_owner,
        "approval_mapping_complete": False,
        "source_semantics": "onlyOwnerNFT: withdraw/execute/config; owner or operators mapping: LP ops; ERC721 approvals do not grant LP ops but can transfer ownership",
        "source_url": oc.SOURCE_ROOT + "src/abstract/SingletonNFTOwned.sol",
    }


def inspect_pool(target, oracle, block, now, index, seq_ok):
    key = read(target, "pools(uint256)", block, [index])
    a, b = oc.as_address(key[0]), oc.as_address(key[1])
    hooks = oc.as_address(key[4])
    spacing = oc.signed(key[3])
    if not (
        key[0] < key[1]
        and key[2] <= 1000000
        and 1 <= spacing <= 32767
        and hooks == oc.ZERO
    ):
        raise ValueError("invalid hookless pool key")
    pool_id = "0x" + oc.digest(b"".join(n.to_bytes(32, "big") for n in key))
    feeds = [oc.read_feed(oracle, a, block, now), oc.read_feed(oracle, b, block, now)]
    check = boolean(
        oc.read(
            oracle,
            "check((address,address,uint24,int24,address),bool,uint256,uint256)",
            block,
            key + [1, 0, 0],
        )[0]
    )
    return {
        "pool_id": pool_id,
        "fee": key[2],
        "tick_spacing": spacing,
        "hookless": True,
        "feeds": [{"usable": f["usable"], "reasons": f["reasons"]} for f in feeds],
        "oracle_spot_passes": seq_ok and check and all(f["usable"] for f in feeds),
    }


# Fixed ABI views only; never extend oracle_check's shared allowlist in place.
VIEWS = {
    "isImplementation(address)": (1, 1),
    "poolCount()": (0, 1),
    "pools(uint256)": (1, 5),
    "priceOracle()": (0, 1),
    "POOL_MANAGER()": (0, 1),
    "TOKEN_ID()": (0, 1),
    "ownerOf(uint256)": (1, 1),
    "getApproved(uint256)": (1, 1),
    "isApprovedForAll(address,address)": (2, 1),
    "operatorCount()": (0, 1),
    "operatorList(uint256)": (1, 1),
    "operators(address)": (1, 1),
    "MAX_POOLS()": (0, 1),
    "ORACLE_TYPE()": (0, 1),
    "PROTOCOL_FEE_BPS()": (0, 1),
}


def read(target, signature, block, args=()):
    if signature not in VIEWS or len(args) != VIEWS[signature][0]:
        raise ValueError("not an approved view selector or argument count")
    if any(type(n) is not int or not 0 <= n < 2**256 for n in args):
        raise ValueError("invalid ABI argument")
    payload = oc.digest(signature.encode())[:8] + "".join(
        n.to_bytes(32, "big").hex() for n in args
    )
    return oc.words(
        oc.rpc("eth_call", [{"to": oc.address(target), "data": "0x" + payload}, block]),
        VIEWS[signature][1],
    )


def cli_address(value):
    try:
        return oc.address(value)
    except ValueError:
        raise argparse.ArgumentTypeError("invalid address (value redacted)") from None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--manager",
        type=cli_address,
        help="explicit public Base manager; never inferred",
    )
    parser.add_argument(
        "--operator",
        type=cli_address,
        help="optional public account permission probe; redacted",
    )
    args = parser.parse_args(argv)
    try:
        result = collect(args.manager, operator=args.operator)
    except (ValueError, KeyError, TypeError, requests.RequestException):
        result = {
            "status": "error",
            "reason": "public_read_failed_or_invalid_input",
            "read_only": True,
            "live_authorized": False,
        }
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "snapshot_checks_pass" else 2


if __name__ == "__main__":
    raise SystemExit(main())
