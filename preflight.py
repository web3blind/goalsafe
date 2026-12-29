"""Connected public Base preflight, NEVER an execution entry point.

API: diagnose(manager, operator, *, rpc=None, clock=unix_time,
gate_factory: Callable = RiskGate) -> sanitized diagnostic dict. RiskProvider implements the
trusted-report callable required by mandate.open_check(*, rpc,
risk_report_provider). Bindings are internal; no public address is returned.

The controller is real; its journal is disposable SYNTHETIC history, not evidence
of operator admission, hourly budget, or production readiness. Sign and post are
unconditionally denied even if all evidence passes. No production journal, key,
signer discovery, dotenv discovery, deployment or write RPC is available here.
"""

import json
import re
import sqlite3
import tempfile
import time
from collections.abc import Callable
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

import requests

import controller
import events
import limits
import mandate
import oracle_check as oc
import risk_evidence
from risk_gate import RiskGate

READ_METHODS = frozenset({
    "eth_chainId", "eth_getBlockByNumber", "eth_getCode", "eth_getBalance",
    "eth_call", "eth_getLogs", "eth_estimateGas", "eth_maxPriorityFeePerGas",
    "eth_getTransactionCount", "eth_getTransactionReceipt", "eth_getTransactionByHash",
})


def unix_time():
    return int(time.time())


class PublicRPC:
    """Fixed public endpoints; deny before network; no raw errors/addresses out.

    Freeze only the safe checkpoint for this bounded diagnostic, not wall time or
    latest/pending state. Canonical numbered headers are always fetched afresh.
    Hash-pinned calls are memoized to avoid hundreds of repeated immutable reads.
    """

    def __init__(self):
        self.session = requests.Session()
        self.safe = None
        self.cache = {}
        self.failures = []
        self.calls = 0

    def __call__(self, method, params):
        if method not in READ_METHODS:
            raise ValueError("NON_READ_ONLY_RPC")
        self.calls += 1
        if method == "eth_getBlockByNumber" and params == ["safe", False] and self.safe:
            return deepcopy(self.safe)
        immutable = (
            method in {"eth_call", "eth_getCode", "eth_getBalance"}
            and len(params) == 2 and isinstance(params[-1], dict)
            and params[-1].get("requireCanonical") is True
            and re.fullmatch(r"0x[0-9a-fA-F]{64}", params[-1].get("blockHash", ""))
        )
        key = json.dumps([method, params], sort_keys=True)
        if immutable and key in self.cache:
            return deepcopy(self.cache[key])
        off_reference = False
        for url in risk_evidence.BASE_RPCS:
            try:
                response = self.session.post(
                    url, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                    timeout=(8, 20), allow_redirects=False,
                    headers={"Cache-Control": "no-cache"},
                )
                response.raise_for_status()
                if response.status_code != 200:
                    raise ValueError("RPC_HTTP_STATUS")
                body = response.json()
                import topup

                if (isinstance(body, dict) and body.get('jsonrpc') == '2.0'
                        and type(body.get('id')) is int and body['id'] == 1
                        and topup.off_reference_rpc_error(method, params, body.get('error'))):
                    off_reference = True
                if (body.get("jsonrpc") != "2.0" or type(body.get("id")) is not int
                        or body["id"] != 1 or "error" in body or "result" not in body):
                    raise ValueError("RPC_INVALID_RESPONSE")
                result = body["result"]
            except (requests.RequestException, ValueError, TypeError) as exc:
                self.failures.append({"method": method, "error": type(exc).__name__})
                continue
            if off_reference:
                raise ValueError('TOPUP_POSITION_OFF_REFERENCE')
            if method == "eth_getBlockByNumber" and params == ["safe", False]:
                if url == risk_evidence.BASE_RPCS[0]:
                    recovered = risk_evidence.recover_lagged_safe(
                        result, None, lambda: datetime.fromtimestamp(unix_time(), UTC)
                    )
                    if recovered:
                        result = recovered[1]
                self.safe = deepcopy(result)
            if immutable:
                self.cache[key] = deepcopy(result)
            return result
        if off_reference:
            raise ValueError('TOPUP_POSITION_OFF_REFERENCE')
        raise ValueError("PUBLIC_RPC_UNAVAILABLE")

    def refresh_observer_safe(self):
        # Never change the pinned checkpoint for admission or reconciliation.
        observer = PublicRPC()
        try:
            return observer("eth_getBlockByNumber", ["safe", False])
        finally:
            observer.close()

    def close(self):
        self.session.close()


class RiskProvider:
    """Fresh gate per invocation; independently bind chain, participants and pin.

    No coverage is inferred from RiskGate's deliberately false generic
    coverage_complete flag. Each bounded assurance requires its actual checks to
    exist without error/reasons, plus the overall mainnet veto to be clear.
    """

    def __init__(self, manager, operator, *, rpc, clock=unix_time, gate_factory: Callable = RiskGate):
        self.manager, self.operator = oc.address(manager), oc.address(operator)
        self.rpc, self.clock, self.gate_factory = rpc, clock, gate_factory
        self.report = None
        self.binding_errors = []
        self.calls = 0

    def __call__(self, *, manager, operator, block_hash, assets, now):
        self.calls += 1
        self.report = None
        self.binding_errors = []
        if (manager != self.manager or operator != self.operator
                or type(now) is not int or not 0 <= self.clock() - now <= 60
                or not isinstance(assets, (tuple, list))
                or len(assets) != len(set(assets))
                or set(assets) not in ({"ETH", "USDC"}, {"ETH", "USDC", "cbBTC"})):
            self.binding_errors.append("RISK_BINDING_INVALID")
            raise ValueError("RISK_BINDING_INVALID")
        head = self.rpc("eth_getBlockByNumber", ["safe", False])
        if (int(self.rpc("eth_chainId", []), 16) != 8453 or head["hash"] != block_hash
                or not 0 <= self.clock() - int(head["timestamp"], 16) <= 300):
            self.binding_errors.append("RISK_BLOCK_BINDING_INVALID")
            raise ValueError("RISK_BLOCK_BINDING_INVALID")
        pinned = self.rpc("eth_getBlockByNumber", [head["number"], False])
        if pinned["hash"] != block_hash:
            self.binding_errors.append("RISK_BLOCK_REORG")
            raise ValueError("RISK_BLOCK_REORG")
        started = self.clock()
        gate = self.gate_factory(
            environment="mainnet", assets=tuple(sorted(assets)),
            subjects=(self.manager, self.operator),
            now=lambda: datetime.fromtimestamp(self.clock(), UTC),
        )
        allowed = gate.check()
        raw = deepcopy(gate.report)
        self.report = raw
        finished = self.clock()
        valid = (
            raw.get("environment") == "mainnet" and raw.get("assets") == sorted(assets)
            and raw.get("scope", {}).get("chain_id") == 8453
            and raw.get("scope", {}).get("assets") == sorted(assets)
            and raw.get("scope", {}).get("blacklist_subjects_count") == 2
            and isinstance(raw.get("snapshot_id"), str) and bool(raw["snapshot_id"])
        )
        try:
            evaluated = events.timestamp(raw["evaluated_at"]).timestamp()
            fresh = started <= evaluated <= finished and 0 <= finished - now <= 60
        except (KeyError, ValueError, TypeError):
            fresh = False
        self.binding_errors = []
        if not valid:
            self.binding_errors.append("RISK_REPORT_BINDING_INVALID")
        if not fresh:
            self.binding_errors.append("RISK_REPORT_STALE")
        # Recheck canonicality after remote evidence; never relabel another block.
        if self.rpc("eth_getBlockByNumber", [head["number"], False])["hash"] != block_hash:
            self.binding_errors.append("RISK_BLOCK_REORG")
        checks = raw.get("checks", {})

        def covered(*names):
            return all(isinstance(checks.get(name), dict)
                       and "error" not in checks[name] and checks[name].get("reasons") == []
                       for name in names)

        coverage = {
            "base_health": covered("base_chain", "base_safe", "base_status"),
            "eth_finality": covered("ethereum"),
            "usdc_assurance": covered("usdc_price", "usdc_reserves", "usdc_token"),
            "security": covered(*("advisory:" + repo for repo in risk_evidence.ADVISORY_REPOS)),
            "events": covered("base_status", "circle_status"),
        }
        if "cbBTC" in assets:
            coverage["cbbtc_backing_redemption"] = covered("cbbtc_reserves")
        clear = (allowed is True and raw.get("allowed") is True
                 and raw.get("reason_codes") == [] and not self.binding_errors)
        return {
            "chain_id": 8453, "manager": self.manager, "operator": self.operator,
            "block_hash": block_hash, "assets": sorted(assets), "environment": "mainnet",
            "allowed": clear, "complete": clear and all(coverage.values()),
            "critical": not clear, "checked_at": now, "expires_at": now + 60,
            "evidence_id": raw.get("snapshot_id"), "coverage": coverage,
        }


def _advisory_date(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", value):
        return None
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return None
    return value


def _risk_summary(provider):
    raw = provider.report or {}
    # Only bounded machine codes and check names; never arbitrary upstream text.
    checks = {name: value for name, value in raw.get("checks", {}).items()
              if name in {"ethereum", "base_chain", "base_safe", "base_status", "circle_status",
                          "usdc_price", "usdc_reserves", "usdc_token"}
              or name in {"advisory:" + repo for repo in risk_evidence.ADVISORY_REPOS}}
    codes = [c for c in raw.get("reason_codes", [])
             if isinstance(c, str) and re.fullmatch(r"[A-Z][A-Z0-9_:/.\-]*", c)]
    reasons = [{"code": r["code"], "check": r.get("detail")}
               for r in raw.get("reasons", [])
               if r.get("code") in codes and r.get("detail") in checks]
    errors = {name: value["error"] for name, value in checks.items()
              if "error" in value and isinstance(value["error"], str)
              and re.fullmatch(r"[A-Za-z0-9_]+", value["error"])
              and not re.search(r"0[xX][0-9a-fA-F]{40}", value["error"])}
    status_ids = {}
    for name in ("base_status", "circle_status"):
        ids = [row["id"] for row in raw.get("checks", {}).get(name, {}).get("issues", [])
               if isinstance(row.get("id"), str) and re.fullmatch(r"[a-z0-9]{12}", row["id"])]
        if ids:
            status_ids[name] = ids
    advisory_ids, advisory_details = {}, {}
    for repo in risk_evidence.ADVISORY_REPOS:
        rows = [row for row in checks.get("advisory:" + repo, {}).get(
            "material_unresolved", []) if isinstance(row.get("id"), str)
            and re.fullmatch(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}", row["id"])]
        if rows:
            advisory_ids[repo] = [row["id"] for row in rows]
            # Publication/check dates and available patches do not establish an
            # incident today, nor prove deployed remediation. The veto is unchanged.
            advisory_details[repo] = [{
                "id": row["id"],
                **{key: _advisory_date(row.get(key))
                   for key in ("published_at", "updated_at", "checked_at")},
                "patch_listed": (row["patch_listed"]
                                 if type(row.get("patch_listed")) is bool else None),
                "evidence_type": "public_security_advisory",
                "applicability": "unresolved",
                "incident_status": "not_confirmed_by_advisory",
                "remediation_status": "deployment_not_verified",
            } for row in rows]
    return {"allowed": raw.get("allowed") is True, "reason_codes": codes,
            "reasons": reasons, "check_errors": errors,
            "status_issue_ids": status_ids, "advisory_ids": advisory_ids,
            "advisory_details": advisory_details,
            "binding_errors": list(provider.binding_errors)}


def diagnose(manager, operator, *, rpc=None, clock=unix_time, gate_factory: Callable = RiskGate):
    """Exercise real controller.run with synthetic journal and denied side effects."""
    owned = rpc is None
    rpc = PublicRPC() if owned else rpc
    provider = RiskProvider(manager, operator, rpc=rpc, clock=clock, gate_factory=gate_factory)
    check = mandate.open_check(rpc=rpc, risk_report_provider=provider)
    result = {"mode": "read_only", "journal": "ephemeral_synthetic_not_production",
              "execution_authorized": False, "controller_risk_reached": False,
              "risk_provider_reached": False, "sign_attempts": 0, "post_attempts": 0}

    def risk_check(candidate, **kwargs):
        result["controller_risk_reached"] = True
        result["candidate"] = {key: candidate[key] for key in
                               ("action", "reason", "block", "principal", "reserve_usdc")}
        return check(candidate, **kwargs)

    def denied_sign(*args, **kwargs):
        result["sign_attempts"] += 1
        raise ValueError("READ_ONLY_SIGN_DENIED")

    def denied_post(*args, **kwargs):
        result["post_attempts"] += 1
        raise ValueError("READ_ONLY_POST_DENIED")

    try:
        latest = int(rpc("eth_getTransactionCount", [operator, "latest"]), 16)
        pending = int(rpc("eth_getTransactionCount", [operator, "pending"]), 16)
        if not 0 <= latest == pending <= 1024:
            raise ValueError("NONCE_NOT_QUIESCENT_OR_TOO_LARGE")
        with tempfile.TemporaryDirectory(prefix="goalsafe-preflight-") as folder:
            path = Path(folder) / "synthetic.sqlite"
            limits.initialize(path)
            with closing(limits.connect(path)) as db, db:
                # This is NOT fabricated production coverage: zero-budget placeholders
                # merely let the real controller inspect an already-used public account.
                db.executemany("INSERT INTO orders VALUES(?,?,?,?,?,?,?,?,?)", [
                    (format(i, "064x"), i, 0, 0, 0, 0, 0, 0, 1) for i in range(latest)
                ])
            result["synthetic_nonce_placeholders"] = latest
            result["controller"] = controller.run(
                path, manager, operator, risk_check=risk_check, sign=denied_sign,
                post=denied_post, rpc=rpc, clock=clock,
            )
            with closing(limits.connect(path)) as db:
                result["orders"] = db.execute("SELECT count(*) FROM orders").fetchone()[0]
                result["intents"] = db.execute("SELECT count(*) FROM controller_intents").fetchone()[0]
    except (ValueError, KeyError, TypeError, OSError, sqlite3.Error) as exc:
        result["diagnostic_error"] = type(exc).__name__
    finally:
        if owned:
            rpc.close()
    result["risk_provider_reached"] = provider.calls > 0
    result["risk"] = _risk_summary(provider)
    if isinstance(rpc, PublicRPC):
        result["rpc_failures"] = rpc.failures
        result["rpc_calls"] = rpc.calls
    return result


def main():
    """Read exactly two PUBLIC address files. Exit 2 for veto/incomplete diagnostics."""
    root = Path(__file__).resolve().parent
    try:
        manager = oc.address((root / ".env.manager").read_text().strip())
        settings = dict(line.split("=", 1) for line in
                        (root / ".env.operator-address").read_text().splitlines() if line)
        if settings["GOALSAFE_CHAIN_ID"] != "8453":
            raise ValueError("wrong chain")
        operator = oc.address(settings["GOALSAFE_OPERATOR_ADDRESS"])
        result = diagnose(manager, operator)
    except (OSError, KeyError, ValueError):
        result = {"mode": "read_only", "execution_authorized": False,
                  "diagnostic_error": "PUBLIC_ADDRESS_INPUT_FAILED"}
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 2  # A diagnostic is never permission to execute, even on green evidence.


if __name__ == "__main__":
    raise SystemExit(main())
