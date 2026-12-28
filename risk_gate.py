"""Fail-closed, public read-only Base veto; never trade authorization.

Mainnet uses bounded live evidence in risk_evidence; unresolved/missing evidence
stops the gate. Sandbox preserves the legacy simulation-only event checks.
No claim of complete market/security coverage or authority to execute trades.
"""

import json
import re
from contextvars import ContextVar
from copy import deepcopy

import events
from risk_evidence import collect_mainnet

_LAST_REPORT: ContextVar[dict | None] = ContextVar("risk_gate_report", default=None)


def _sandbox_component(component):
    name = component["name"]
    return bool(re.search(r"\b(sandbox|testnet)\b", name, re.IGNORECASE)) and not bool(
        re.search(r"\b(mainnet|production|base)\b", name, re.IGNORECASE)
    )


def _validate_status(body, observed):
    """events.py omits overall status and operational rows; validate those too."""
    data = json.loads(
        body,
        object_pairs_hook=events.unique_object,
        parse_constant=events.reject_constant,
    )
    if data["status"]["indicator"] not in {"none", "minor", "major", "critical"}:
        raise ValueError("unknown overall status")
    if not isinstance(data["components"], list) or not data["components"]:
        raise ValueError("missing component coverage")
    if not isinstance(data["incidents"], list):
        raise TypeError("missing incident coverage")
    ids = set()
    for component in data["components"]:
        cid = events.required_text(component["id"])
        events.required_text(component["name"])
        events.required_text(component["status"])
        if cid in ids or events.timestamp(component["updated_at"]) > observed:
            raise ValueError("duplicate or future component")
        ids.add(cid)
    return data


class RiskGate:
    """Each check fetches anew; report is replaced, never reused as approval.

    fetch/now are dependency-injection seams for public transports and tests.
    Only exact 'mainnet' and 'sandbox' environments are accepted.
    """

    def __init__(
        self,
        *,
        environment="mainnet",
        assets=("ETH", "USDC", "cbBTC"),
        fetch=None,
        rpc=None,
        subjects=(),
        now=events.utcnow,
    ):
        self.environment = environment
        self.assets = assets
        self.fetch = fetch
        self.rpc = rpc
        self.subjects = subjects
        self.now = now
        self.report = {}

    def _block(self, code, detail, event_id=None):
        if code not in self.report["reason_codes"]:
            self.report["reason_codes"].append(code)
        self.report["reasons"].append(
            {
                "code": code,
                "detail": detail,
                "event_id": event_id,
            }
        )

    def _inspect_event(self, event, statuses):
        if event["kind"] == "news":
            evaluated = events.timestamp(self.report["evaluated_at"])
            if evaluated - events.timestamp(event["updated_at"]) >= events.ALERT_WINDOW:
                self.report["ignored_event_ids"].append(event["id"])
                return
            self._block(
                "UNREVIEWED_EVENT",
                "News is unreviewed evidence, not ETH health.",
                event["id"],
            )
            return
        source = statuses[event["source_id"]]
        components = {c["id"]: c for c in source["components"]}
        affected = event["components"]
        # Never use title/body keywords as proof of sandbox-only impact.
        sandbox_only = bool(affected) and all(
            c["id"] in components and _sandbox_component(components[c["id"]])
            for c in affected
        )
        if self.environment == "mainnet" and sandbox_only:
            self.report["ignored_event_ids"].append(event["id"])
            return
        if event["kind"] == "component":
            self._block(
                "COMPONENT_NOT_OPERATIONAL",
                "Component is not operational.",
                event["id"],
            )
        elif event["status"] != "resolved" or event["resolved_at"] is None:
            self._block(
                "ACTIVE_INCIDENT",
                "Active or unconfirmed incident; relevance not cleared.",
                event["id"],
            )
        elif not (
            events.timestamp(event["created_at"])
            <= events.timestamp(event["resolved_at"])
            <= events.timestamp(event["updated_at"])
        ):
            self._block(
                "INVALID_RESOLUTION",
                "Resolution chronology is inconsistent.",
                event["id"],
            )

    def check(self):
        self.report = {
            "environment": self.environment,
            "allowed": False,
            "reason_codes": [],
            "reasons": [],
            "execution_authorized": False,
            "coverage_complete": False,
            "status_sources_complete": False,
            "sources": [],
            "snapshot_id": None,
            "ignored_event_ids": [],
            "limitations": [
                "Bounded public status, RPC, Kraken and repository advisories; not all market risks.",
                "Issuer reports/status are not independent backing or redemption guarantees.",
                "Reserve verification is historical and limited to the exact reviewed report.",
                "Historical material advisories require deployed-version/exposure evidence.",
                "Blacklist checks cover supplied participants only, not future issuer freezes.",
                "Sandbox pass is simulation-only; never reuse it for mainnet execution.",
            ],
        }
        if self.environment not in ("mainnet", "sandbox"):
            self._block("INVALID_ENVIRONMENT", "Use exact mainnet or sandbox.")
            return False
        if (
            not isinstance(self.assets, (tuple, list))
            or not all(isinstance(a, str) for a in self.assets)
            or len(set(self.assets)) != len(self.assets)
            or set(self.assets)
            not in ({"ETH", "USDC"}, {"USDC", "cbBTC"}, {"ETH", "USDC", "cbBTC"})
        ):
            self._block(
                "INVALID_ASSETS", "Use ETH/USDC, USDC/cbBTC or both, exact symbols."
            )
            return False
        self.report["assets"] = list(self.assets)
        if self.environment == "mainnet":
            try:
                evidence = collect_mainnet(
                    assets=self.assets,
                    subjects=self.subjects,
                    fetch=self.fetch,
                    rpc=self.rpc,
                    now=self.now,
                )
                self.report.update(evidence)
                self.report["status_sources_complete"] = all(
                    name in evidence["checks"]
                    and "error" not in evidence["checks"][name]
                    and not evidence["checks"][name].get(
                        "missing_scope_components", True
                    )
                    for name in ("base_status", "circle_status")
                )
            except Exception as exc:  # noqa: BLE001 -- fail-closed public boundary
                self._block("SOURCE_DATA_INVALID", type(exc).__name__)
            self.report["allowed"] = not self.report["reason_codes"]
            return self.report["allowed"]
        raw = {}

        def capture(url):
            body = (self.fetch or events.fetch_public)(url)
            raw[url] = body
            return body

        try:
            snapshot = events.collect(fetch=capture, now=self.now)
            self.report["sources"] = snapshot["sources"]
            self.report["snapshot_id"] = snapshot["snapshot_id"]
            self.report["evaluated_at"] = self.now().isoformat()
            events.check_snapshot(
                snapshot, events.timestamp(self.report["evaluated_at"])
            )
            statuses = {}
            for record in snapshot["sources"]:
                if record["kind"] == "statuspage":
                    statuses[record["id"]] = _validate_status(
                        raw[record["url"]], events.timestamp(record["fetched_at"])
                    )
            self.report["status_sources_complete"] = True
            for source_id, data in statuses.items():
                has_issue = any(
                    c["status"] != "operational" for c in data["components"]
                )
                has_issue |= any(i["status"] != "resolved" for i in data["incidents"])
                if data["status"]["indicator"] != "none" and not has_issue:
                    self._block(
                        "UNEXPLAINED_STATUS",
                        "Aggregate status has unexplained risk: " + source_id,
                    )
            for event in snapshot["events"]:
                self._inspect_event(event, statuses)
        except Exception as exc:  # noqa: BLE001 -- fail-closed public transport boundary
            # Boundary: custom transport/parser/clock failures must revoke approval.
            # Never include upstream exception messages in machine-actionable reasons.
            self._block("SOURCE_DATA_INVALID", type(exc).__name__)
        self.report["allowed"] = not self.report["reason_codes"]
        return self.report["allowed"]


def check() -> bool:
    """Default mainnet veto for both LP pairs; obtain reasons via get_report()."""
    gate = RiskGate()
    allowed = gate.check()
    _LAST_REPORT.set(deepcopy(gate.report))
    return allowed


def get_report() -> dict:
    """Context-local copy of the last module check (never a reusable permit)."""
    report = _LAST_REPORT.get()
    if report is None:
        return {
            "allowed": False,
            "reason_codes": ["NOT_CHECKED"],
            "execution_authorized": False,
        }
    return deepcopy(report)


if __name__ == "__main__":
    check()
    print(json.dumps(get_report(), indent=2, ensure_ascii=False))
