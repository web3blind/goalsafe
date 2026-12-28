import json
import unittest
from decimal import Decimal as D

import fee_budget as f

CALL = {"from": "0x" + "11" * 20, "to": "0x" + "22" * 20, "data": "0x12345678"}
HASH = "0x" + "ab" * 32


class Node:
    def __init__(self):
        self.calls = []
        self.balance = 10**15
        self.chain = "0x2105"
        self.changed = False

    def __call__(self, method, params):
        self.calls.append((method, params))
        if method == "eth_chainId":
            return self.chain
        if method == "eth_getBlockByNumber":
            return {
                "number": "0x10",
                "hash": HASH if not self.changed else "0x" + "cd" * 32,
                "baseFeePerGas": "0x3e8",
                "timestamp": "0x123",
            }
        if method == "eth_estimateGas":
            assert params == [CALL, "0x10"]
            return hex(100000)
        if method == "eth_maxPriorityFeePerGas":
            return hex(100)
        if method == "eth_getBalance":
            return hex(self.balance)
        if method == "eth_call":
            assert params[1] == "0x10"
            data = params[0]["data"]
            n = int(data[10:], 16)
            if data[2:10] == f.o.digest(b"getL1FeeUpperBound(uint256)")[:8]:
                return "0x" + format(50000000, "064x")
            return "0x" + format(n * 2 + 17, "064x")
        raise AssertionError(method)


class FeeBudget(unittest.TestCase):
    def test_components_and_json(self):
        node = Node()
        report = f.estimate(CALL, "0x10", D(3000), rpc=node)
        self.assertEqual(report["l2_fee_wei"], "110000000")
        self.assertEqual(report["l1_fee_upper_bound_wei"], "50000000")
        self.assertEqual(report["operator_fee_wei"], "200017")
        self.assertEqual(report["total_fee_wei"], "160200017")
        self.assertEqual(report["budget_fee_wei"], "302240017")
        self.assertTrue(report["within_budget_at_snapshot"])
        self.assertEqual(report["total_budget_wei"], "1000000000000000")
        self.assertEqual(report["l1_fee_method"], "getL1FeeUpperBound(uint256)")
        self.assertEqual(len(report["sources"]), 3)
        self.assertFalse(report["guaranteed"])
        self.assertFalse(report["execution_authorized"])
        self.assertEqual(json.loads(json.dumps(report)), report)
        self.assertNotIn(CALL["from"], json.dumps(report))
        self.assertNotIn(CALL["to"], json.dumps(report))

    def test_strict_input_before_network(self):
        cases = [
            ({**CALL, "value": "0x0"}, "0x10", D(3000), 0),
            ({**CALL, "data": "0x123"}, "0x10", D(3000), 0),
            ({**CALL, "from": "bad"}, "0x10", D(3000), 0),
            (CALL, "latest", D(3000), 0),
            (CALL, "0x010", D(3000), 0),
            (CALL, "0x10", 3000.0, 0),
            (CALL, "0x10", D("NaN"), 0),
            (CALL, "0x10", D("Infinity"), 0),
            (CALL, "0x10", D(0), 0),
            (CALL, "0x10", D(-1), 0),
            (CALL, "0x10", D(3000), -1),
            (CALL, "0x10", D(3000), True),
        ]
        for call, block, price, spent in cases:
            with self.subTest(call=call, block=block, price=price, spent=spent):
                node = Node()
                with self.assertRaises(ValueError):
                    f.estimate(call, block, price, rpc=node, spent_wei=spent)
                self.assertEqual(node.calls, [])

    def test_budget_and_balance_fail_closed(self):
        node = Node()
        for price, spent, balance in [
            (D(100000000), 0, 10**15),
            (D(3000), 10**15, 10**15),
            (D(3000), 0, 0),
        ]:
            node.balance = balance
            self.assertFalse(
                f.estimate(CALL, "0x10", price, rpc=node, spent_wei=spent)[
                    "within_budget_at_snapshot"
                ]
            )
        node.balance = 302240017
        self.assertTrue(
            f.estimate(CALL, "0x10", D(3000), rpc=node, spent_wei=10**15 - 302240017)[
                "within_budget_at_snapshot"
            ]
        )
        node.balance -= 1
        self.assertFalse(
            f.estimate(CALL, "0x10", D(3000), rpc=node)["within_budget_at_snapshot"]
        )

    def test_rpc_failures_never_become_zero(self):
        for failure in ("chain", "future", "reorg", "abi", "revert", "zero_gas"):
            node = Node()

            def rpc(method, params, failure=failure, node=node):
                if failure == "chain" and method == "eth_chainId":
                    return "0x1"
                if (
                    failure == "future"
                    and method == "eth_getBlockByNumber"
                    and params[0] == "safe"
                ):
                    return {**node(method, params), "number": "0xf"}
                if method == "eth_estimateGas":
                    if failure == "revert":
                        raise ValueError("execution reverted")
                    if failure == "zero_gas":
                        return "0x0"
                    if failure == "reorg":
                        node.changed = True
                if failure == "abi" and method == "eth_call":
                    return "0x"
                return node(method, params)

            with self.subTest(failure=failure), self.assertRaises(ValueError):
                f.estimate(CALL, "0x10", D(3000), rpc=rpc)

    def test_rlp_prefixes_and_unsigned_size(self):
        self.assertEqual(f.rlp(0), b"\x80")
        self.assertEqual(f.rlp(127), b"\x7f")
        self.assertEqual(f.rlp([b"cat", b"dog"]), b"\xc8\x83cat\x83dog")
        node = Node()
        report = f.estimate(CALL, "0x10", D(3000), rpc=node)
        # Envelope has no signature: oracle adds its own signature overhead.
        expected = 1 + len(
            f.rlp(
                [
                    8453,
                    2**64 - 1,
                    2**256 - 1,
                    2**256 - 1,
                    2**64 - 1,
                    bytes.fromhex(CALL["to"][2:]),
                    0,
                    bytes.fromhex(CALL["data"][2:]),
                    [],
                ]
            )
        )
        self.assertEqual(report["unsigned_tx_size_envelope"], expected)
        self.assertEqual(f.rlp(b"x" * 56)[:2], b"\xb8\x38")

    def test_transport_rejects_broadcast(self):
        with self.assertRaises(ValueError):
            f.public_rpc("eth_sendRawTransaction", ["0x"])


if __name__ == "__main__":
    unittest.main()
