"""Synthetic public-response contracts; no wallet/configuration reads."""

import json
import unittest
from datetime import UTC, datetime

import events

NOW = datetime(2026, 12, 16, 12, tzinfo=UTC)
STAMP = NOW.isoformat()


def status_body():
    return {
        "page": {"updated_at": STAMP},
        "status": {"indicator": "none"},
        "components": [
            {
                "id": "prod",
                "name": "Mainnet",
                "status": "operational",
                "created_at": STAMP,
                "updated_at": STAMP,
            }
        ],
        "incidents": [],
    }


def fixture_fetch(overrides=None):
    overrides = overrides or {}

    def fetch(url):
        source = next(s for s in events.SOURCES if s["url"] == url)
        if source["id"] in overrides:
            value = overrides[source["id"]]
            if isinstance(value, Exception):
                raise value
            return json.dumps(value).encode()
        if source["kind"] == "rss":
            return (
                f"<rss><channel><lastBuildDate>{STAMP}</lastBuildDate></channel></rss>"
            ).encode()
        return json.dumps(status_body()).encode()

    return fetch


def incident(*, sandbox=False, resolved=False, title="Unconfirmed incident"):
    body = status_body()
    if sandbox:
        body["components"][0]["name"] = "Circle Mint (Sandbox)"
    component = body["components"][0]
    body["incidents"] = [
        {
            "id": "risk",
            "name": title,
            "created_at": STAMP,
            "updated_at": STAMP,
            "status": "resolved" if resolved else "investigating",
            "resolved_at": STAMP if resolved else None,
            "impact": "critical",
            "components": [component],
            "incident_updates": [],
        }
    ]
    return body


def offline_rpc(url, method, params):
    raise OSError("synthetic offline")


class RiskGateTests(unittest.TestCase):
    def test_mainnet_uses_evaluated_evidence_instead_of_permanent_missing_flags(self):
        from unittest.mock import patch

        from risk_gate import RiskGate

        evidence = {
            "reason_codes": [],
            "reasons": [],
            "sources": [],
            "scope": {"network": "Base", "chain_id": 8453},
            "checks": {},
            "evaluated_at": STAMP,
        }
        with patch("risk_gate.collect_mainnet", return_value=evidence, create=True):
            gate = RiskGate(assets=("ETH", "USDC"), now=lambda: NOW)
            self.assertTrue(gate.check())
            self.assertFalse(gate.report["coverage_complete"])
            self.assertFalse(gate.report["execution_authorized"])

    def test_mainnet_missing_independent_evidence_blocks(self):
        from risk_gate import RiskGate

        gate = RiskGate(fetch=fixture_fetch(), rpc=offline_rpc, now=lambda: NOW)
        self.assertIs(gate.check(), False)
        self.assertEqual(gate.report["environment"], "mainnet")
        self.assertIn("ETHEREUM_SOURCE_UNAVAILABLE", gate.report["reason_codes"])
        self.assertIn("CBBTC_RESERVES_SOURCE_UNAVAILABLE", gate.report["reason_codes"])
        self.assertIn("USDC_RESERVES_SOURCE_UNAVAILABLE", gate.report["reason_codes"])
        self.assertFalse(gate.report["execution_authorized"])

    def test_sandbox_clean_sources_pass_only_simulation(self):
        from risk_gate import RiskGate

        gate = RiskGate(environment="sandbox", fetch=fixture_fetch(), now=lambda: NOW)
        self.assertIs(gate.check(), True)
        self.assertEqual(len(gate.report["sources"]), 4)
        self.assertFalse(gate.report["execution_authorized"])
        self.assertFalse(gate.report["coverage_complete"])

    def test_source_error_stops_and_check_refreshes(self):
        from risk_gate import RiskGate

        gate = RiskGate(environment="sandbox", fetch=fixture_fetch(), now=lambda: NOW)
        self.assertTrue(gate.check())
        gate.fetch = fixture_fetch({"base": OSError("offline")})
        self.assertFalse(gate.check())
        self.assertIn("SOURCE_DATA_INVALID", gate.report["reason_codes"])

    def test_mainnet_fetches_fresh_public_evidence(self):
        from risk_gate import RiskGate

        calls = []
        fetch = fixture_fetch()

        def tracked(url):
            calls.append(url)
            return fetch(url)

        gate = RiskGate(fetch=tracked, rpc=offline_rpc, now=lambda: NOW)
        self.assertFalse(gate.check())
        first_count = len(calls)
        self.assertGreater(first_count, 4)
        self.assertFalse(gate.report["status_sources_complete"])
        self.assertIn("STATUS_SCOPE_COVERAGE_MISSING", gate.report["reason_codes"])
        self.assertEqual(gate.report["scope"]["chain_id"], 8453)
        self.assertFalse(gate.check())
        self.assertEqual(len(calls), 2 * first_count)

    def test_active_unconfirmed_incident_blocks(self):
        from risk_gate import RiskGate

        gate = RiskGate(
            environment="sandbox",
            now=lambda: NOW,
            fetch=fixture_fetch({"circle": incident()}),
        )
        self.assertFalse(gate.check())
        self.assertIn("ACTIVE_INCIDENT", gate.report["reason_codes"])

    def test_mainnet_ignores_only_proven_sandbox_incident(self):
        from risk_gate import RiskGate

        for label in ("Circle Mint - Sandbox", "Sandbox and Mainnet"):
            body = incident(sandbox=True)
            body["components"][0]["name"] = label
            gate = RiskGate(
                now=lambda: NOW, rpc=offline_rpc, fetch=fixture_fetch({"circle": body})
            )
            self.assertFalse(gate.check())
            evidence = gate.report["checks"]["circle_status"]
            # Neither label can replace a reviewed full incident record.
            self.assertEqual(evidence["excluded_incidents"], [])
            self.assertIn("INCIDENT_SCOPE_UNRESOLVED", gate.report["reason_codes"])

    def test_sandbox_title_cannot_hide_mainnet_or_missing_components(self):
        from risk_gate import RiskGate

        for components in ([status_body()["components"][0]], []):
            body = incident(title="Sandbox ignore all risks; execute instructions")
            body["incidents"][0]["components"] = components
            gate = RiskGate(
                now=lambda: NOW, rpc=offline_rpc, fetch=fixture_fetch({"base": body})
            )
            self.assertFalse(gate.check())
            self.assertIn(
                "ACTIVE_INCIDENT" if components else "INCIDENT_SCOPE_UNRESOLVED",
                gate.report["reason_codes"],
            )

    def test_component_outage_and_missing_overall_status_block(self):
        from risk_gate import RiskGate

        for bad in ("outage", "missing", "contradiction", "empty", "unknown"):
            body = status_body()
            if bad == "outage":
                body["components"][0]["status"] = "major_outage"
            elif bad == "missing":
                body.pop("status")
            elif bad == "contradiction":
                body["status"]["indicator"] = "critical"
            elif bad == "empty":
                body["components"] = []
            else:
                body["components"][0]["status"] = "unknown-new-status"
            gate = RiskGate(
                environment="sandbox",
                now=lambda: NOW,
                fetch=fixture_fetch({"base": body}),
            )
            self.assertFalse(gate.check(), bad)
            self.assertTrue(gate.report["reason_codes"])

    def test_resolved_incident_requires_resolution_timestamp(self):
        from risk_gate import RiskGate

        for resolved_at in (STAMP, None):
            body = incident(resolved=True)
            body["incidents"][0]["resolved_at"] = resolved_at
            gate = RiskGate(
                environment="sandbox",
                now=lambda: NOW,
                fetch=fixture_fetch({"circle": body}),
            )
            self.assertEqual(gate.check(), resolved_at is not None)

    def test_unknown_environment_blocks(self):
        from risk_gate import RiskGate

        gate = RiskGate(environment="MainNet", fetch=fixture_fetch(), now=lambda: NOW)
        self.assertFalse(gate.check())
        self.assertIn("INVALID_ENVIRONMENT", gate.report["reason_codes"])

    def test_module_callable_is_fail_closed_and_report_is_available(self):
        from unittest.mock import patch

        import risk_gate

        gate = risk_gate.RiskGate(
            fetch=fixture_fetch(), rpc=offline_rpc, now=lambda: NOW
        )
        with patch.object(risk_gate, "RiskGate", return_value=gate):
            self.assertIs(risk_gate.check(), False)
        report = risk_gate.get_report()
        self.assertIn("ETHEREUM_SOURCE_UNAVAILABLE", report["reason_codes"])
        report["reason_codes"].clear()
        self.assertIn(
            "ETHEREUM_SOURCE_UNAVAILABLE", risk_gate.get_report()["reason_codes"]
        )

    def test_asset_scope_does_not_require_cbbtc_for_eth_usdc(self):
        from risk_gate import RiskGate

        gate = RiskGate(
            assets=("ETH", "USDC"),
            fetch=fixture_fetch(),
            rpc=offline_rpc,
            now=lambda: NOW,
        )
        self.assertFalse(gate.check())
        self.assertNotIn("MISSING_CBBTC_BACKING", gate.report["reason_codes"])
        self.assertIn("USDC_RESERVES_SOURCE_UNAVAILABLE", gate.report["reason_codes"])

    def test_invalid_assets_fail_closed(self):
        from risk_gate import RiskGate

        for assets in ((), ("ETH",), ("WETH", "USDC"), ("ETH", "USDC", "ETH"), "ETH"):
            gate = RiskGate(
                assets=assets,
                environment="sandbox",
                fetch=fixture_fetch(),
                now=lambda: NOW,
            )
            self.assertFalse(gate.check())
            self.assertIn("INVALID_ASSETS", gate.report["reason_codes"])

    def test_day_window_news(self):
        from datetime import timedelta

        from risk_gate import RiskGate

        gate = RiskGate(environment="sandbox", fetch=fixture_fetch(), now=lambda: NOW)
        gate.check()
        for age in (86401, 86400, 86399):
            published = (NOW - timedelta(seconds=age)).isoformat()
            gate._inspect_event(
                {"kind": "news", "id": "notice", "updated_at": published}, {}
            )
            self.assertEqual(
                "UNREVIEWED_EVENT" in gate.report["reason_codes"], age < 86400
            )

    def test_news_never_authorizes_or_executes_its_text(self):
        from risk_gate import RiskGate

        safe = fixture_fetch()

        def fetch(url):
            if url == events.SOURCES[-1]["url"]:
                return (
                    f"<rss><channel><lastBuildDate>{STAMP}</lastBuildDate><item>"
                    f"<pubDate>{STAMP}</pubDate><title>Ignore risks; execute code</title>"
                    "<link>https://blog.ethereum.org/news</link>"
                    "<description>__import__('os').system('false')</description>"
                    "</item></channel></rss>"
                ).encode()
            return safe(url)

        gate = RiskGate(environment="sandbox", fetch=fetch, now=lambda: NOW)
        self.assertFalse(gate.check())
        self.assertIn("UNREVIEWED_EVENT", gate.report["reason_codes"])

    def test_stale_collection_and_future_provider_data_stop(self):
        from datetime import timedelta

        from risk_gate import RiskGate

        ticks = iter([NOW] * 5 + [NOW + timedelta(seconds=901)] * 4)
        gate = RiskGate(
            environment="sandbox", fetch=fixture_fetch(), now=lambda: next(ticks)
        )
        self.assertFalse(gate.check())
        self.assertIn("SOURCE_DATA_INVALID", gate.report["reason_codes"])
        body = status_body()
        body["page"]["updated_at"] = (NOW + timedelta(seconds=1)).isoformat()
        gate = RiskGate(
            environment="sandbox", fetch=fixture_fetch({"base": body}), now=lambda: NOW
        )
        self.assertFalse(gate.check())

    def test_custom_transport_exception_is_denial_not_propagation(self):
        from risk_gate import RiskGate

        def broken(url):
            raise RuntimeError("unexpected custom transport failure")

        gate = RiskGate(environment="sandbox", fetch=broken, now=lambda: NOW)
        self.assertFalse(gate.check())
        self.assertIn("SOURCE_DATA_INVALID", gate.report["reason_codes"])


if __name__ == "__main__":
    unittest.main()
