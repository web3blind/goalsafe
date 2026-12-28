"""Offline ABI vectors and RPC fixtures only; no real manager or network."""

import unittest

import maintenance as m

MANAGER = "0x" + "11" * 20
CALLER = "0x" + "22" * 20
IMPL = "0x" + "33" * 20
SALT = "0x" + "ab" * 32
HASH = "0x" + "cd" * 32


def word(n):
    return format(n % 2**256, "064x")


def context(**changes):
    values = {
        "manager": MANAGER,
        "caller": CALLER,
        "implementation": IMPL,
        "chain_id": 8453,
        "block_number": 123,
        "block_hash": HASH,
    }
    values.update(changes)
    return m.Context(**values)


def position(**changes):
    values = {
        "currency0": "0x" + "00" * 20,
        "currency1": "0x" + "44" * 20,
        "fee": 3000,
        "tick_spacing": 60,
        "hooks": "0x" + "00" * 20,
        "tick_lower": -120,
        "tick_upper": 120,
        "liquidity": 10000,
        "opened_at": 100,
    }
    values.update(changes)
    return m.Position(**values)


class BuildTests(unittest.TestCase):
    def test_claim_static_official_abi_vector(self):
        plan = m.build_claim_fees(context(), position(), salt=SALT)
        self.assertEqual(
            m.build_call(plan),
            {
                "from": CALLER,
                "to": MANAGER,
                "value": "0x0",
                "gas": hex(5_000_000),
                "data": "0x4effae80" + "ab" * 32,
            },
        )

    def test_recenter_static_tuple_has_no_offset_and_sign_extends_int24(self):
        plan = m.build_recenter(
            context(),
            position(),
            salt=SALT,
            new_tick_lower=-240,
            new_tick_upper=180,
            zero_for_one=False,
            swap_amount_in=0,
            swap_price_limit=0,
            min_amount_out=0,
            min_liquidity=9000,
        )
        expected = "0x1bb7c460" + "ab" * 32
        expected += "".join(word(n) for n in (-240, 180, 0, 0, 0, 0, 9000))
        self.assertEqual(m.build_call(plan)["data"], expected)

    def test_recenter_rejects_bad_explicit_parameters(self):
        base = {
            "salt": SALT,
            "new_tick_lower": -240,
            "new_tick_upper": 180,
            "zero_for_one": False,
            "swap_amount_in": 0,
            "swap_price_limit": 0,
            "min_amount_out": 0,
            "min_liquidity": 9000,
        }
        for change in (
            {"swap_amount_in": 1},
            {"swap_price_limit": 1},
            {"min_amount_out": 1},
            {"min_liquidity": 0},
            {"min_liquidity": 2**128},
            {"min_liquidity": True},
            {"new_tick_lower": -241},
            {"new_tick_upper": -300},
            {"new_tick_lower": -887280},
            {"zero_for_one": 1},
            {"new_tick_lower": -120, "new_tick_upper": 120},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                m.build_recenter(context(), position(), **(base | change))

    def test_claim_rejects_invalid_context_and_closed_or_unsafe_position(self):
        for change in (
            {"caller": "0x123"},
            {"manager": IMPL},
            {"chain_id": True},
            {"chain_id": 1},
            {"block_number": -1},
            {"block_hash": "latest"},
            {"implementation": "0x" + "00" * 20},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                m.build_claim_fees(context(**change), position(), salt=SALT)
        for change in (
            {"liquidity": 0},
            {"liquidity": 2**128},
            {"liquidity": True},
            {"tick_spacing": 0},
            {"tick_spacing": 32768},
            {"fee": 2**23},
            {"hooks": CALLER},
            {"tick_lower": -121},
            {"currency0": CALLER, "currency1": CALLER},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                m.build_claim_fees(context(), position(**change), salt=SALT)
        with self.assertRaises(ValueError):
            m.build_claim_fees(context(), position(), salt="0x12")


class RPCFixture:
    def __init__(
        self,
        *,
        owner=CALLER,
        operator=0,
        overrides=None,
        fail_operation=False,
        reorg=False,
    ):
        self.calls = []
        self.block_reads = 0
        self.reorg = reorg
        self.fail_operation = fail_operation
        self.responses = {
            "2c5426f3": "0x" + word(3001),
            "6352211e": "0x" + word(int(owner, 16)),
            "13e7c9d8": "0x" + word(operator),
            "9fedf616": "0x"
            + "".join(
                word(n)
                for n in (0, int("44" * 20, 16), 3000, 60, 0, -120, 120, 10000, 100)
            ),
            "4effae80": "0x",
            "1bb7c460": "0x",
        }
        self.responses.update(overrides or {})

    def __call__(self, method, params):
        self.calls.append((method, params))
        if method == "eth_chainId":
            return "0x2105"
        if method == "eth_getBlockByNumber":
            assert params == ["0x7b", False]
            self.block_reads += 1
            return {
                "number": "0x7b",
                "hash": "0x" + "ef" * 32
                if self.reorg and self.block_reads > 1
                else HASH,
            }
        assert params[-1] == {"blockHash": HASH, "requireCanonical": True}
        if method == "eth_getCode":
            if params[0] == IMPL:
                return "0x6000"
            assert params[0] == MANAGER
            return (
                "0x363d3d373d3d3d363d73" + IMPL[2:] + "5af43d82803e903d91602b57fd5bf3"
            )
        assert method == "eth_call", "unexpected or state-changing RPC"
        call = params[0]
        assert call["to"] == MANAGER
        selector = call["data"][2:10]
        if selector in ("4effae80", "1bb7c460"):
            assert call["from"] == CALLER and call["value"] == "0x0"
            if self.fail_operation:
                raise RuntimeError("revert containing sensitive provider content")
        return self.responses[selector]


class SimulationTests(unittest.TestCase):
    def test_claim_owner_simulates_pinned_state_without_broadcast(self):
        rpc = RPCFixture()
        plan = m.build_claim_fees(context(), position(), salt=SALT)
        result = m.simulate(plan, rpc=rpc)
        self.assertEqual(result["status"], "simulation_pass")
        self.assertFalse(result["live_authorized"])
        self.assertTrue(result["read_only"])
        self.assertEqual(rpc.block_reads, 2)
        operation = [
            params[0]
            for method, params in rpc.calls
            if method == "eth_call" and params[0]["data"].startswith("0x4effae80")
        ]
        self.assertEqual(operation, [m.build_call(plan)])

    def test_recenter_operator_uses_actual_from_not_nft_approval(self):
        rpc = RPCFixture(owner=IMPL, operator=1)
        plan = m.build_recenter(
            context(),
            position(),
            salt=SALT,
            new_tick_lower=-240,
            new_tick_upper=180,
            zero_for_one=True,
            swap_amount_in=0,
            swap_price_limit=0,
            min_amount_out=0,
            min_liquidity=9000,
        )
        self.assertEqual(m.simulate(plan, rpc=rpc)["status"], "simulation_pass")
        self.assertTrue(
            any(
                params[0]["data"] == "0x13e7c9d8" + word(int(CALLER, 16))
                for method, params in rpc.calls
                if method == "eth_call"
            )
        )

    def test_mismatch_and_malformed_abi_fail_before_maintenance_call(self):
        for overrides in (
            {"2c5426f3": "0x" + word(2001)},
            {"6352211e": "0x" + word(0)},
            {"6352211e": "0x" + word(2**160)},
            {"9fedf616": "0x"},
            {"9fedf616": "0x" + word(0) * 9},
        ):
            rpc = RPCFixture(overrides=overrides)
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                m.simulate(
                    m.build_claim_fees(context(), position(), salt=SALT), rpc=rpc
                )
            self.assertFalse(
                any(
                    params[0]["data"].startswith("0x4effae80")
                    for method, params in rpc.calls
                    if method == "eth_call"
                )
            )

    def test_unauthorized_or_noncanonical_operator_is_rejected(self):
        for operator in (0, 2):
            with self.subTest(operator=operator), self.assertRaises(ValueError):
                m.simulate(
                    m.build_claim_fees(context(), position(), salt=SALT),
                    rpc=RPCFixture(owner=IMPL, operator=operator),
                )

    def test_bad_chain_code_and_block_metadata_stop_before_operation(self):
        cases = [
            ("eth_chainId", "0x1"),
            ("eth_getCode", "0x"),
            ("eth_getCode", "0x6000"),
            ("eth_getBlockByNumber", None),
            ("eth_getBlockByNumber", {"number": "0x7b", "hash": None}),
        ]
        for bad_method, bad_result in cases:
            fixture = RPCFixture()

            def rpc(
                method,
                params,
                bad_method=bad_method,
                bad_result=bad_result,
                fixture=fixture,
            ):
                if method == bad_method:
                    return bad_result
                return fixture(method, params)

            with self.subTest(method=bad_method, result=bad_result):
                with self.assertRaises(ValueError):
                    m.simulate(
                        m.build_claim_fees(context(), position(), salt=SALT), rpc=rpc
                    )
                self.assertFalse(
                    any(
                        params[0]["data"].startswith("0x4effae80")
                        for method, params in fixture.calls
                        if method == "eth_call"
                    )
                )

    def test_manually_forged_plan_is_revalidated_without_rpc(self):
        calls = []
        plan = m.Plan(context(), position(), SALT, "execute")
        with self.assertRaises(ValueError):
            m.simulate(plan, rpc=lambda *args: calls.append(args))
        self.assertEqual(calls, [])

    def test_every_position_field_is_bound_to_snapshot(self):
        original = RPCFixture().responses["9fedf616"]
        for index in range(9):
            data = original[2:]
            changed = "0x" + data[: index * 64] + word(1) + data[(index + 1) * 64 :]
            with self.subTest(index=index), self.assertRaises(ValueError):
                m.simulate(
                    m.build_claim_fees(context(), position(), salt=SALT),
                    rpc=RPCFixture(overrides={"9fedf616": changed}),
                )

    def test_revert_and_reorg_never_report_success(self):
        for rpc in (
            RPCFixture(fail_operation=True),
            RPCFixture(reorg=True),
            RPCFixture(overrides={"4effae80": "0x" + word(1)}),
        ):
            with self.subTest(rpc=rpc), self.assertRaises(ValueError) as caught:
                m.simulate(
                    m.build_claim_fees(context(), position(), salt=SALT), rpc=rpc
                )
            self.assertNotIn("sensitive", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
