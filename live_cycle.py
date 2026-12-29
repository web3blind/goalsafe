"""One production OPEN/recovery cycle; no key discovery or journal initialization.

Caller supplies an existing durable limits journal and an explicit trusted signer.
Only controller admission can reach the one-shot Base HTTPS broadcast. Timeouts
and invalid replies are ambiguous, never permission to retry; restart reconciles
from the durable journal. No CLI, scheduler, wallet or configuration discovery.
"""

import http.client
import json
import re
from contextlib import closing, nullcontext

import controller
import mandate
import oracle_check as oc
import preflight
import risk_evidence
import service_history

_STATUSES = frozenset({"BUSY", "HOLD", "REVIEW", "PENDING", "SETTLED", "REVERTED"})
_REASONS = frozenset(
    {
        "service_not_due",
        "service_no_candidates",
        "service_rejected",
        "service_evidence_unavailable",
        "SERVICE_EXISTING_STRESS_CAP",
        "exclusive_controller_lock",
        "admission_failed",
        "ai_hold",
        "ai_window_expired",
        "ai_sources_stale",
        "ai_clock_invalid",
        "action_cooldown",
        "entry_not_open",
        "unresolved_or_failed_journal",
        "ambiguous_signing_intent",
        "fee_budget_exceeded",
        "signing_or_final_gate_failed",
        "receipt_or_poststate_unverified",
        "capped_validation_failed",
        "capped_signer_unsupported",
        "topup_settlement_unavailable",
        "topup_signer_unsupported",
        "capital_return_price_unverified",
        "capital_review",
    }
)


def _broadcast_once():
    """One exact endpoint, one request, bounded reply; no retry or redirects."""
    used = False

    def post(raw):
        nonlocal used
        if used:
            raise ValueError("BROADCAST_ALREADY_ATTEMPTED")
        used = True
        if not isinstance(raw, bytes) or not raw or len(raw) > 131072 or raw[0] != 2:
            raise ValueError("BROADCAST_ENVELOPE_INVALID")
        connection = None
        try:
            connection = http.client.HTTPSConnection(
                "base-rpc.publicnode.com", 443, timeout=20
            )
            connection.request(
                "POST",
                "/",
                body=json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "eth_sendRawTransaction",
                        "params": ["0x" + raw.hex()],
                    }
                ).encode("ascii"),
                headers={"Content-Type": "application/json"},
            )
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError("BROADCAST_HTTP_INVALID")
            body = response.read(4097)
            if len(body) > 4096:
                raise ValueError("BROADCAST_REPLY_OVERSIZE")
            reply = risk_evidence.decode(body)
            expected = "0x" + oc.digest(raw)
            if (
                not isinstance(reply, dict)
                or set(reply) != {"jsonrpc", "id", "result"}
                or reply["jsonrpc"] != "2.0"
                or type(reply["id"]) is not int
                or reply["id"] != 1
                or not isinstance(reply["result"], str)
                or reply["result"].lower() != expected
            ):
                raise ValueError("BROADCAST_REPLY_INVALID")
            return expected
        except Exception:  # noqa: BLE001 -- never expose raw envelopes or upstream payloads
            raise ValueError("BROADCAST_UNCONFIRMED") from None
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:  # noqa: BLE001 -- cleanup must not leak transport errors either
                    raise ValueError("BROADCAST_UNCONFIRMED") from None

    return post


def _service_result(value):
    """Public observation summary, never an execution/admission permit.

    Detailed ABI evidence remains in the namespaced observation journal. Do not
    propagate arbitrary diagnostics, inventory, calldata or authorization flags.
    """
    value = value if isinstance(value, dict) else {}
    decision = value.get("decision")
    decision = decision if isinstance(decision, dict) else {}
    reason = decision.get("reason")
    known = {
        "missing_service_prerequisites",
        "canonical_history_reset",
        "duplicate_safe_block",
        "no_open_positions",
        "observation_read_failed",
    }
    action = decision.get("action")
    if action not in {"HOLD", "REVIEW"} or reason not in known:
        action, reason = "REVIEW", "observation_read_failed"
    result = {
        "read_only": True,
        "live_authorized": False,
        "missing_prerequisites": service_history.MISSING.copy(),
        "decision": {
            "action": action,
            "reason": reason,
            "execution_authorized": False,
            "live_authorized": False,
            "calldata": None,
            "call": None,
            "principal": 0,
        },
    }
    failure = decision.get("read_failure")
    if reason == "observation_read_failed" and failure in (
        "safe_stale", "safe_future", "rpc_unavailable", "checkpoint_age", "snapshot_invalid"
    ):
        result["decision"]["read_failure"] = failure
    for key in ("block", "observed_at", "last_run_at"):
        number = value.get(key)
        if number is None or type(number) is int and number >= 0:
            result[key] = number
    digest = value.get("block_hash")
    if isinstance(digest, str) and re.fullmatch(r"0x[0-9a-f]{64}", digest):
        result["block_hash"] = digest
    positions = value.get("positions")
    result["position_count"] = len(positions) if isinstance(positions, dict) else None
    return result


def _result(value):
    """Only known controller/observation machine states and public digests leave."""
    if not isinstance(value, dict) or value.get("status") not in _STATUSES:
        return {"status": "REVIEW", "reason": "cycle_failed"}
    result = {"status": value["status"]}
    if value.get("reason") in _REASONS:
        result["reason"] = value["reason"]
    if result.get("reason") == "admission_failed" and value.get("check_failed") in (
        *controller.CHECK_FAILURES.values(),
        "io",
        "journal",
    ):
        result["check_failed"] = value["check_failed"]
    digest = value.get("tx_hash")
    if isinstance(digest, str) and re.fullmatch(r"0x[0-9a-f]{64}", digest):
        result["tx_hash"] = digest
    if 'topup_diagnostics' in value:
        import topup

        result['topup_diagnostics'] = topup.public_diagnostics(value['topup_diagnostics'])
    if "service_observation" in value:
        result["service_observation"] = _service_result(value["service_observation"])
    return result


def run_cycle(
    db,
    manager,
    operator,
    *,
    sign,
    rpc=None,
    clock=preflight.unix_time,
    service_evidence=None,
    advisor=None,
):
    """Run real independent admission or read-only recovery, with mandatory signer.

    rpc defaults to preflight.PublicRPC (including receipt/transaction recovery
    reads). Injection replaces reads only, never the write endpoint. Return is a
    sanitized controller status/reason/tx_hash and optional non-authorizing
    service_observation summary. Observation REVIEW stays explicit and never
    grants missing servicing prerequisites. No diagnostic nonce placeholders or
    implicit journal initialization are used.

    service_evidence optionally binds an operator-trusted provider of pinned
    Pool/Policy economics, NET claim proceeds, all-in cost and stateful simulated
    positions/balances (see service_mandate). It is separately invoked for planning,
    independent validation and both fixed-call refresh boundaries. No provider is
    invented from history or the public risk report: the default remains fail-closed
    for servicing. Recovery needs neither provider nor a fresh signing permit.
    """
    try:
        if not callable(sign) or not callable(clock):
            raise TypeError("EXPLICIT_SIGNER_AND_CLOCK_REQUIRED")
        manager, operator = oc.address(manager), oc.address(operator)
        context = closing(preflight.PublicRPC()) if rpc is None else nullcontext(rpc)
        with context as transport:
            provider = preflight.RiskProvider(
                manager, operator, rpc=transport, clock=clock
            )
            check = mandate.open_check(rpc=transport, risk_report_provider=provider)
            service = (
                mandate.service_check(
                    rpc=transport,
                    risk_report_provider=provider,
                    service_evidence=service_evidence,
                )
                if service_evidence is not None
                else None
            )
            result = _result(
                controller.run(
                    db,
                    manager,
                    operator,
                    risk_check=check,
                    advisor=advisor,
                    risk_source=provider,
                    service_check=service,
                    service_evidence=service_evidence,
                    sign=sign,
                    post=_broadcast_once(),
                    rpc=transport,
                    clock=clock,
                )
            )
            raw = getattr(provider, "report", None) or {}
            if result.get("reason") == "ai_hold" and raw.get("ai_local_refusal") in (
                "ai_window_expired", "ai_sources_stale", "ai_clock_invalid",
            ):
                result["reason"] = raw["ai_local_refusal"]
            if result.get("reason") == "ai_hold" and raw.get("ai_local_refusal") in (
                "wire_or_window",
                "selector_context",
            ):
                result["reason"] = "ai_local_refusal"
            if result.get("reason") == "ai_hold" and raw.get("news_hold") in (
                "news_missing",
                "news_security",
            ):
                result["reason"] = raw["news_hold"]
            if (
                result.get("reason") == "admission_failed"
                and raw.get("allowed") is False
            ):
                result["reason"] = "risk_stop"
            return result
    except Exception:  # noqa: BLE001 -- sanitized boundary; interrupts retain crash semantics
        return {"status": "REVIEW", "reason": "cycle_failed"}
