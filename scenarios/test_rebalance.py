"""Offline feasibility boundaries, not a proposed shrink or trading authority."""

import unittest
from copy import deepcopy
from dataclasses import replace
from decimal import Decimal as D
from fractions import Fraction as F

import decision
import entry
import portfolio
import servicing
import valuation
from test_servicing import fixture, prepare


class RebalanceFeasibility(unittest.TestCase):
    def test_second_only_three_dollar_admission(self):
        import test_second_lp as lp

        helper = lp.SecondLPTests()
        rpc = lp.DualRPC()
        # bounded portfolio: a valid incumbent below $40 plus idle ETH leaves ~$4.
        rpc.seed(39)
        rpc.free["ETH"] = 35 * 10**14
        rpc.free["USDC"] -= 7_000_000
        option = helper.candidate(rpc)
        self.assertEqual(option["action"], "OPEN", option["reason"])
        self.assertTrue(3_000_000 <= option["principal"] < 5_000_000)
        approved = helper.approve(rpc, option)
        self.assertEqual(len(approved["prior_positions"]), 1)
        rpc.free["ETH"] += 10**15  # Remaining headroom now below the $3 floor.
        self.assertNotEqual(helper.candidate(rpc)["action"], "OPEN")

    def test_second_service_is_salt_scoped(self):
        first, second = "a", "b"
        h = {
            "inventory": {"positions": [{"salt": first}, {"salt": second}]},
            "_second_salt": second,
        }
        for target, minimum in ((first, 5), (second, 3)):
            h["_service_option"] = ("RECENTER", target)
            self.assertEqual(
                servicing.service_policy(h, entry.POLICY).min_position_usd, D(minimum)
            )
        h.pop("_second_salt")
        self.assertEqual(
            servicing.service_policy(h, entry.POLICY).min_position_usd, D(5)
        )

    def test_five_dollar_floor_remains_effective(self):
        h = fixture()
        p = h["pools"][0]
        prices = {s: D(a["price_usd"]) for s, a in h["valuation"]["assets"].items()}
        policy = replace(h["policy"], min_position_usd=entry.POLICY.min_position_usd)
        self.assertEqual(policy.min_position_usd, D(5))
        self.assertIsNone(
            servicing._inventory_fit(
                decision._band(p, policy),
                p,
                policy,
                [10**30, 10**30],
                prices,
                D("4.99"),
            )
        )

    def test_single_sided_burn_cannot_fund_active_no_swap_recenter(self):
        h = fixture(one_sided=True)
        result = prepare(h)
        self.assertEqual(result["action"], "REVIEW")
        self.assertEqual(result["reason"], "no_swap_recenter_infeasible")
        self.assertIsNone(result["calldata"])
        diagnostic = next(iter(result["infeasibility"].values()))
        self.assertFalse(diagnostic["centered_inventory_feasible"])
        self.assertFalse(diagnostic["directional_restores_active_liquidity"])

    def test_in_range_position_cannot_be_shrunk_by_service_options(self):
        h = fixture(outside=False)
        self.assertEqual(prepare(h)["action"], "HOLD")
        self.assertEqual(
            servicing.options(h["manager"], h["operator"], now=10000, history=h), []
        )

    def test_worst_sums_two_endpoints_and_both_free_volatile_assets(self):
        h = fixture()
        value = h["valuation"]
        eth = deepcopy(h["inventory"]["positions"][0])
        btc = dict(
            eth,
            currency0=valuation.TOKENS["USDC"],
            currency1=valuation.TOKENS["cbBTC"],
            tick_lower=-200,
            tick_upper=200,
            liquidity=str(10**8),
        )
        value["_prior_positions"] = [eth, btc]
        value["assets"]["ETH"]["free_raw"] = str(10**15)
        value["assets"]["cbBTC"]["free_raw"] = "123"
        expected = F(0)
        for symbol, row, edge, index in (
            ("ETH", eth, eth["tick_lower"], 0),
            ("cbBTC", btc, btc["tick_upper"], 1),
        ):
            raw = decision._amounts(
                int(row["liquidity"]),
                row["tick_lower"],
                row["tick_upper"],
                valuation.sqrt_at_tick(edge),
            )[index]
            asset = value["assets"][symbol]
            expected += (
                F(raw + int(asset["free_raw"]))
                * F(D(asset["price_usd"]))
                / 10 ** valuation.DECIMALS[symbol]
            )
        self.assertEqual(portfolio.worst(value), expected)
        value["positions"] = [{"principal_usd": "24.75"}, {"principal_usd": "5.25"}]
        self.assertEqual(portfolio.lp(value), D("30.00"))
        value["principal_usd"] = "51"
        self.assertEqual(portfolio.risk_base(value), D(50))

    def test_released_eth_is_not_removed_from_portfolio_risk(self):
        h = fixture()
        value = h["valuation"]
        row = deepcopy(h["inventory"]["positions"][0])
        # At the volatile endpoint all released principal stays volatile unless
        # there is a separate authorized conversion. Burning is not de-risking.
        price = valuation.sqrt_at_tick(row["tick_lower"])
        released = valuation.principal_amounts(
            int(row["liquidity"]), row["tick_lower"], row["tick_upper"], price
        )[0]
        value["_prior_positions"] = [row]
        before = portfolio.worst(value)
        free = int(value["assets"]["ETH"]["free_raw"])
        value["assets"]["ETH"]["free_raw"] = str(free + released)
        value["_prior_positions"] = []
        after = portfolio.worst(value)
        rounding_unit = F(D(value["assets"]["ETH"]["price_usd"])) / 10**18
        self.assertGreaterEqual(after, before - rounding_unit)
        self.assertLessEqual(after, before)


if __name__ == "__main__":
    unittest.main()
