"""Evidence-bound exclusions for native Base USDC LP, not a financial permit.

Integration API: classify_incident(summary_incident, full_incident) returns
scope=out_of_scope ONLY for a byte-canonical reviewed full official record.
Any edit/new update/missing detail/unknown incident returns unknown; caller MUST
retain INCIDENT_SCOPE_UNRESOLVED. Fetch full details using the fixed public URL
https://status.circle.com/api/v2/incidents/{id}.json. Caller owns provenance,
HTTP freshness, strict JSON parsing and existing chronology/schema validation.
Never pass untrusted offline data as fresh issuer evidence. No title/time/name
heuristic and no general NLP interpretation is used.

Review 2026-12-16: full updates and detail history establish ZKsync sandbox
(mainnet explicitly unaffected), Noble testnet, Noble phased sunset and TRON
phased sunset, respectively. All four active records matched their detail API.
History page 1 corroborates the first three. Pages 2..12 returned the SAME 50
records (pagination not working); TRON is corroborated by its full detail history,
NOT by a claim of exhaustive archive coverage. A new historical/global notice
must be reviewed, not silently excluded.

component_scope(component, catalogue) explains only pinned sandbox/testnet and
Cronos CCTP leaves, and consistent aggregate groups with ALL faulty children
excluded. Standalone 3rd Party Infrastructure & Systems remains UNKNOWN: current
incident text does not prove that its persistent aggregate partial outage has
no other cause. Resolved history contains other mainnet incidents referencing it;
resolved incident component rows reflect current state, not resolution-time state.
Do not overwrite that unresolved guard from excluded incident IDs.

Integration contract: extend transport allowlist
for detail endpoints, fetch all current full records, call classify_incident BEFORE
structured exclusions (a changed incident must not fall through to name-only
exclusion), and component_scope BEFORE normal aggregate evaluation. Preserve Base
USDC/global Minting/Redeeming coverage, chronology/freshness checks, all unknown
components and other reserve/event/attestation guards. This helper is used by
risk_evidence.inspect_status and cannot clear STOP on its own. Live verification
uses public API GETs only; this module writes nothing and authorizes no execution.
"""

import hashlib
import json

_REVIEWED = {
    "d2yp6qz93dn4": (
        "ccc334d00b55ca66e5c00c4db757e221618af3abce6a4a0526dc8c6a3d17b355",
        "ZKsync sandbox only; original update explicitly excludes mainnet",
    ),
    "f7nwnx750zt9": (
        "0df0d5ef7adaee925326443e3ab81035153d67d2e176549d475e982dec047d08",
        "Noble USDC/CCTP V1 phased sunset; full update and scoped components",
    ),
    "6fv2lv26v606": (
        "4af3ae81af302f96ed1eef2e81c629905ba608180eb6e2d551c4e9fac4cc8961",
        "Noble testnet outage only in both full updates",
    ),
    "n34f3bz1p5df": (
        "33f49897b79a0d3cea3aba9aebf276673a656dfaba38694685ad56fafb12e721",
        "TRON phased sunset in both full updates; no component scope inferred",
    ),
}


_LEAVES = {
    "8zdfwjmnfbj2": "de228916118a43e0851efb57ba90805822d604955587f985b8489b5381d37a0f",
    "yh98qv06rmtv": "8ac084ace032f9900e97cd926c6d3a605dce980944dd5016125447d6d963715e",
    "7nr87921q2tg": "fd9dfdf659b59d3f70ac9fe60e6062b92fe62efd9c39c7ee8b544262bd3195c6",
    "2zzf6r3t7ys8": "1370ed0db4205d9114d90ca912b287858029fa8e63437a9110a7233a3aa2e59d",
}
_GROUP_DIGESTS = {
    "p2bbvm73kk7q": "3899f8898de6649e3984200ecdeb3a7a7f25cf4aea92c954b8b73411f87532ae",
    "mpq977jmhkfc": "4b2dc1a7b3c6df4f036d1f79b02d3aa338721018747e4e8d1a209a810999ed97",
    "4819qyt11mhl": "51c1cac79eb9726f24c3a89ee65553dcf1193ad19b6044482c00ceb53b053a48",
}
_GROUPS = {
    "p2bbvm73kk7q": "Circle Cross-Chain Transfer Protocol",
    "mpq977jmhkfc": "Circle Mint",
    "4819qyt11mhl": "Circle Testnet Faucet",
}
_STATES = {
    "operational",
    "degraded_performance",
    "partial_outage",
    "major_outage",
    "under_maintenance",
}


def component_scope(component, catalogue):
    """Unknown on malformed topology or any new/changed faulty leaf evidence.

    Leaves are exact reviewed full-record pins; group scope is ONLY an
    explanation of observed faulty children, never all future group failures.
    Caller must use the SAME complete, validated official catalogue.
    """
    unknown = {"scope": "unknown", "reason": "COMPONENT_SCOPE_UNRESOLVED"}
    if not isinstance(component, dict) or not isinstance(catalogue, list):
        return unknown
    by_id = {}
    for row in catalogue:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str):
            return unknown
        if row["id"] in by_id or row.get("status") not in _STATES:
            return unknown
        by_id[row["id"]] = row
    cid = component.get("id")
    if not isinstance(cid, str) or by_id.get(cid) != component:
        return unknown
    try:
        digest = hashlib.sha256(
            json.dumps(
                component,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode()
        ).hexdigest()
    except (TypeError, ValueError):
        return unknown
    if cid in _LEAVES:
        parent = by_id.get(component.get("group_id"), {})
        if (
            digest == _LEAVES[cid]
            and parent.get("group") is True
            and cid in parent.get("components", [])
            and parent.get("name") == _GROUPS.get(parent.get("id"))
        ):
            return {
                "scope": "out_of_scope",
                "evidence_sha256": digest,
                "basis": "reviewed sandbox/testnet or Cronos CCTP leaf",
            }
        return unknown
    if (
        cid not in _GROUPS
        or digest != _GROUP_DIGESTS.get(cid)
        or component.get("name") != _GROUPS[cid]
        or component.get("group") is not True
        or component.get("group_id")
    ):
        return unknown
    ids = component.get("components")
    if not isinstance(ids, list) or not ids or not all(isinstance(x, str) for x in ids):
        return unknown
    actual = [r["id"] for r in catalogue if r.get("group_id") == cid]
    if len(set(ids)) != len(ids) or set(actual) != set(ids):
        return unknown
    bad = [by_id[x] for x in ids if by_id[x]["status"] != "operational"]
    if not bad or not all(
        component_scope(row, catalogue)["scope"] == "out_of_scope" for row in bad
    ):
        return unknown
    return {
        "scope": "out_of_scope",
        "basis": "all faulty children independently pinned",
        "faulty_child_ids": [row["id"] for row in bad],
    }


def classify_incident(incident, full_incident):
    """Pure classifier; changed, absent or malformed evidence is unknown/STOP."""
    result = {"scope": "unknown", "reason": "INCIDENT_SCOPE_UNRESOLVED"}
    if not isinstance(incident, dict) or not isinstance(full_incident, dict):
        return result
    iid = incident.get("id")
    if not isinstance(iid, str) or iid not in _REVIEWED:
        return result
    try:
        canonical = json.dumps(
            full_incident,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode()
    except (TypeError, ValueError):
        return result
    digest = hashlib.sha256(canonical).hexdigest()
    approved, basis = _REVIEWED[iid]
    if digest != approved or incident != full_incident:
        return result
    return {
        "id": iid,
        "scope": "out_of_scope",
        "basis": basis,
        "evidence_sha256": digest,
        "url": "https://status.circle.com/api/v2/incidents/" + iid + ".json",
    }
