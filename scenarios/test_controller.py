"""Offline controller integration: real planner, synthetic FD signer, no network."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from copy import deepcopy
from pathlib import Path

import entry
import inventory
import limits
import oracle_check as oc
import reconciliation as rec
import shadow
import test_signer as signer_fixtures
from test_entry import MANAGER, OPERATOR, EntryRPC
from test_valuation import encoded


class ControllerRPC(EntryRPC):
    def __init__(self):
        super().__init__()
        self.sender = OPERATOR
        self.latest_nonce = self.pending_nonce = 0
        self.latest_hash = "0x" + format(10000, "064x")
        self.exact_calls = []

    def __call__(self, method, params):
        if method in {"eth_call", "eth_getCode", "eth_getBalance"} and isinstance(
            params[-1], str
        ):
            params = [
                *params[:-1],
                {
                    "blockHash": "0x" + format(int(params[-1], 16), "064x"),
                    "requireCanonical": True,
                },
            ]
        if method == "eth_getTransactionCount":
            return hex(
                self.pending_nonce if params[1] == "pending" else self.latest_nonce
            )
        if method == "eth_getTransactionReceipt":
            return None
        if method == "eth_estimateGas":
            return hex(200000)
        if method == "eth_maxPriorityFeePerGas":
            return "0x1"
        if method == "eth_getBalance" and params[0] == self.sender:
            return hex(10**16)
        if method == "eth_getBlockByNumber":
            p = ["safe", False] if params[0] == "latest" else params
            row = super().__call__(method, p)
            row["baseFeePerGas"] = "0x2"
            if params[0] == "latest":
                row["hash"] = self.latest_hash
            return row
        if method == "eth_call":
            data = params[0]["data"]
            if data.startswith("0x" + oc.digest(b"getL1FeeUpperBound(uint256)")[:8]):
                return encoded(1000)
            if data.startswith("0x" + oc.digest(b"getOperatorFee(uint256)")[:8]):
                return encoded(100)
            if data == shadow.encode("operatorList(uint256)", 0):
                return encoded(int(self.sender, 16))
            if data.startswith("0x" + oc.digest(shadow.ALLOC.encode())[:8]):
                if "gas" in params[0]:
                    self.exact_calls.append(deepcopy(params))
                return super().__call__(method, params)
        return super().__call__(method, params)


def mandate(candidate, *, manager, operator, now):
    """Test-only independent approver; production must use authenticated evidence."""
    words = [
        int(candidate["calldata"][i : i + 64], 16)
        for i in range(10, len(candidate["calldata"]), 64)
    ][2:]
    leg = dict(zip(rec.LEG_FIELDS, words))
    for key in ("pool_id", "salt"):
        leg[key] = "0x" + format(leg[key], "064x")
    for key in ("tick_lower", "tick_upper"):
        leg[key] = inventory.narrow_signed(leg[key], 24)
    leg["zero_for_one"] = bool(leg["zero_for_one"])
    e = candidate["expected"]
    return {
        "chain_id": 8453,
        "manager": manager,
        "operator": operator,
        "action": "OPEN",
        "block_hash": candidate["block_hash"],
        "checked_at": now,
        "expires_at": now + 60,
        "complete": True,
        "critical": False,
        "approved_leg": leg,
        "expected_position": {
            **{k: e[k] for k in ("pool_id", "salt", "tick_lower", "tick_upper")},
            "liquidity_min": e["min_liquidity"],
            "liquidity_max": e["max_liquidity"],
        },
        "prior_positions": [],
        "expected_usdc_delta": [e["usdc_delta_min"], e["usdc_delta_max"]],
        "expected_asset_balances": {
            a: [0, candidate["quote_out"] if a == oc.ZERO else 0]
            for a in rec.CORE_ASSETS
        },
        "reserve_usdc": candidate["reserve_usdc"],
    }


class MinedRPC:
    """Receipt/state extension of the genuine entry fixture, no module mocks."""

    def __init__(self, base, tx, raw):
        self.base, self.tx = base, tx
        self.digest = oc.digest(raw)
        words = [
            int(tx["data"][i : i + 64], 16) for i in range(10, len(tx["data"]), 64)
        ][2:]
        self.leg = dict(zip(rec.LEG_FIELDS, words))
        self.liquidity = words[-1]
        self.principal = words[5] + words[9]
        self.receipt = {
            "transactionHash": "0x" + self.digest,
            "blockHash": "0x" + format(10001, "064x"),
            "blockNumber": hex(10001),
            "transactionIndex": "0x0",
            "from": base.sender,
            "to": MANAGER,
            "type": "0x2",
            "status": "0x1",
            "gasUsed": hex(200000),
            "effectiveGasPrice": "0x1",
            "l1Fee": hex(1000),
            "operatorFeeScalar": "0x0",
            "operatorFeeConstant": hex(100),
            "logs": [],
        }
        topic_manager = encoded(int(MANAGER, 16))
        self.log(
            inventory.POOL_MANAGER,
            "Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)",
            [encoded(words[0]), topic_manager],
            encoded(words[7], -words[5], words[6], self.liquidity, -200312, 500),
        )
        self.log(
            inventory.POOL_MANAGER,
            "ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)",
            [encoded(words[0]), topic_manager],
            encoded(words[2], words[3], self.liquidity, words[1]),
        )
        self.log(MANAGER, "Allocated(uint256)", [], encoded(1))
        self.log(
            rec.USDC,
            "Transfer(address,address,uint256)",
            [topic_manager, encoded(int(inventory.POOL_MANAGER, 16))],
            encoded(self.principal),
        )

    def log(self, address, signature, topics, data):
        self.receipt["logs"].append(
            {
                **{
                    k: self.receipt[k]
                    for k in (
                        "transactionHash",
                        "blockHash",
                        "blockNumber",
                        "transactionIndex",
                    )
                },
                "address": address,
                "topics": ["0x" + oc.digest(signature.encode()), *topics],
                "data": data,
                "removed": False,
                "logIndex": hex(len(self.receipt["logs"])),
            }
        )

    def __call__(self, method, params):
        if method == "eth_getTransactionReceipt":
            return deepcopy(self.receipt)
        if method == "eth_getTransactionByHash":
            return {
                **{
                    k: self.receipt[k]
                    for k in (
                        "blockHash",
                        "blockNumber",
                        "transactionIndex",
                        "from",
                        "to",
                        "type",
                    )
                },
                "hash": "0x" + self.digest,
                "nonce": hex(self.tx["nonce"]),
                "input": self.tx["data"],
                "chainId": hex(8453),
                "value": "0x0",
                "accessList": [],
            }
        if method == "eth_getBlockByNumber":
            n = 10001 if params[0] == "safe" else int(params[0], 16)
            row = self.base(method, [hex(n), False])
            return {**row, "parentHash": "0x" + format(n - 1, "064x")}
        if method == "eth_getCode":
            params = [
                params[0],
                {"blockHash": self.base.latest_hash, "requireCanonical": True},
            ]
        if method == "eth_getBalance":
            return "0x0"
        if method == "eth_call":
            call, block = params
            parent = block == hex(10000)
            selector = call["data"][:10]
            results = {
                "openPositionCount()": encoded(0 if parent else 1),
                "openSalts(uint256)": encoded(self.leg["salt"]),
                "positionOf(bytes32)": encoded(
                    0,
                    int(rec.USDC, 16),
                    500,
                    10,
                    0,
                    self.leg["tick_lower"],
                    self.leg["tick_upper"],
                    self.liquidity,
                    10002,
                ),
                "balanceOf(address)": encoded(
                    (50_000_000 if parent else 50_000_000 - self.principal)
                    if call["to"] == rec.USDC
                    else 0
                ),
                "isJovian()": encoded(1),
                "getOperatorFee(uint256)": encoded(100),
                "extsload(bytes32)": encoded(
                    self.base.sqrt | ((self.base.tick % 2**24) << 160) | (500 << 208)
                ),
            }
            for signature, result in results.items():
                if selector == "0x" + oc.digest(signature.encode())[:8]:
                    return result
            params = [
                call,
                {"blockHash": self.base.latest_hash, "requireCanonical": True},
            ]
        return self.base(method, params)


class ControllerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signer_fixtures.SignerTests.setUpClass()

    def real_sign(self, transaction, **policy):
        import controller

        self.signs.append(deepcopy(transaction))
        fixture = signer_fixtures.SignerTests()
        with fixture.fds() as (key, password):
            return controller.verified_signer(key, password)(transaction, **policy)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "controller.sqlite"
        limits.initialize(self.db)
        self.rpc = ControllerRPC()
        self.posts = []
        self.signs = []
        self.now = 10001

    def run_controller(self, **overrides):
        import controller

        args = {
            "risk_check": mandate,
            "sign": self.no_sign,
            "post": self.post,
            "rpc": self.rpc,
            "clock": lambda: self.now,
        }
        args.update(overrides)
        return controller.run(self.db, MANAGER, self.rpc.sender, **args)



    def no_sign(self, *args, **kwargs):
        self.signs.append(args)
        raise ValueError("synthetic signer unavailable")

    def post(self, raw):
        self.posts.append(raw)
        return "0x" + oc.digest(raw)


































if __name__ == "__main__":
    unittest.main()
