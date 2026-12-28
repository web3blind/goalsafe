"""Bounded public read-only Base ETH/USDC evidence, NOT an execution permit.

No keys, environment files, wallet access, disk writes or transaction RPC methods.
Ethereum finality is corroborated by two independent RPC operators; status pages
are issuer reports, not independent backing audits. HTTP observation freshness is
not a claim that the underlying reserve report or last trade is current.

Only the reviewed USDC report URL and exact PDF bytes qualify, subject to
measurement freshness. Neither a filename nor a different PDF is accepted.
"""

import hashlib
import json
import re
import time
from collections.abc import Callable
from datetime import datetime
from decimal import Decimal
from email.utils import parsedate_to_datetime
from html import unescape
from itertools import pairwise
from urllib.parse import unquote

import requests

import cbbtc_por
import circle_identity
import circle_report
import circle_scope
import events

ETH_RPCS = ("https://ethereum-rpc.publicnode.com", "https://eth.drpc.org")
BASE_RPCS = ("https://base-rpc.publicnode.com", "https://base.gateway.tenderly.co")
BASE_SAFE_EXTRA = "https://mainnet.base.org"
STATUS_URLS = {
    "base": "https://status.base.org/api/v2/summary.json",
    "circle": "https://status.circle.com/api/v2/summary.json",
}
PRICE_URL = "https://api.kraken.com/0/public/Ticker?pair=USDCUSD"
PRICE_TRADES_URL = "https://api.kraken.com/0/public/Trades?pair=USDCUSD&count=1"
TRANSPARENCY_URL = "https://www.circle.com/transparency"
CONTRACTS_URL = "https://developers.circle.com/stablecoins/usdc-contract-addresses"
USDC_BASE = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
ADVISORY_REPOS = (
    "ethereum/go-ethereum",
    "ethereum/consensus-specs",
    "ethereum-optimism/optimism",
    "circlefin/stablecoin-evm",
)
ADVISORY_URLS = tuple(
    "https://api.github.com/repos/" + repo + "/security-advisories?per_page=100&page=1"
    for repo in ADVISORY_REPOS
)
PDF_PATTERN = (
    r"https://6778953\.fs1\.hubspotusercontent-na1\.net/hubfs/6778953/"
    r'USDCAttestationReports/[^"<>\s]+\.pdf'
)
_ALLOWED_GET = {
    cbbtc_por.URL,
    *STATUS_URLS.values(),
    PRICE_URL,
    PRICE_TRADES_URL,
    TRANSPARENCY_URL,
    CONTRACTS_URL,
    circle_identity.URL,
    *ADVISORY_URLS,
}
_METHODS = {
    "eth_chainId",
    "eth_syncing",
    "eth_getBlockByNumber",
    "eth_getCode",
    "eth_call",
}
_COMPONENT_STATES = {
    "operational",
    "degraded_performance",
    "partial_outage",
    "major_outage",
    "under_maintenance",
}
_INCIDENT_STATES = {
    "investigating",
    "identified",
    "monitoring",
    "resolved",
    "postmortem",
}
# Exact network labels from Circle's own structured component catalogue. Unknown
# labels never get an automatic exclusion. ETH/BASE and issuer-wide remain in scope.
_OTHER_CIRCLE_CHAINS = {
    "ALGO",
    "APTOS",
    "ARB",
    "AVAX",
    "CARDANO",
    "CELO",
    "CODEX",
    "CRONOS",
    "EDGE",
    "FLOW",
    "HBAR",
    "HYPEREVM",
    "INK",
    "LINEA",
    "MONAD",
    "MORPH",
    "NEAR",
    "NOBLE",
    "OP",
    "PAH",
    "PHAROS",
    "PLASMA",
    "PLUME",
    "POLY",
    "SEI",
    "SOL",
    "SONIC",
    "STRK",
    "SUI",
    "TRX",
    "UNI",
    "WORLDCHAIN",
    "XDC",
    "XLM",
    "XRP",
    "ZKS",
    "INJ",
    "XLAYER",
    "ARC",
    "WORLD CHAIN",
}


def decode(body):
    return json.loads(
        body,
        object_pairs_hook=events.unique_object,
        parse_constant=events.reject_constant,
    )


def source_age_budget(url):
    """Live evidence <=5min; reference identity <=24h; historical PDF <=90d.

    PDF cache age is NOT attestation measurement age or proof of backing. The
    reserve check still blocks until actual opinion/date/figures are verified.
    """
    if url in {CONTRACTS_URL, TRANSPARENCY_URL, circle_identity.URL}:
        return 86400
    if re.fullmatch(PDF_PATTERN, url):
        return 90 * 86400
    return 300


class _RateLimited(Exception):
    """Only a real HTTP 429 at the public RPC transport boundary."""

    def __init__(self, retry_after):
        self.retry_after = retry_after


def _valid_read_params(method, params):
    if not isinstance(params, list):
        return False
    if method in {"eth_chainId", "eth_syncing"}:
        return params == []
    if len(params) != 2:
        return False
    block = params[0] if method == "eth_getBlockByNumber" else params[1]
    if not isinstance(block, str) or not (
        block in {"latest", "safe", "finalized"}
        or re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", block)
    ):
        return False
    if method == "eth_getBlockByNumber":
        return params[1] is False
    if method == "eth_getCode":
        return isinstance(params[0], str) and bool(
            re.fullmatch(r"0x[0-9a-fA-F]{40}", params[0])
        )
    call = params[0]
    return (
        method == "eth_call"
        and isinstance(call, dict)
        and set(call) == {"to", "data"}
        and isinstance(call["to"], str)
        and bool(re.fullmatch(r"0x[0-9a-fA-F]{40}", call["to"]))
        and isinstance(call["data"], str)
        and bool(re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", call["data"]))
    )


def _retry_delay(header, fallback, now):
    if header is None:
        return fallback
    if re.fullmatch(r"[0-9]+", header):
        # Avoid parsing unbounded integers supplied by a remote server.
        return int(header) if len(header) <= 6 else 6
    try:
        date = parsedate_to_datetime(header)
        if date.tzinfo is None:
            return None
        return max(0, (date - now).total_seconds())
    except (ValueError, TypeError, OverflowError):
        return None


class PublicTransport:
    """Fixed URLs and fixed read-only JSON-RPC methods; never follows redirects."""

    def __init__(self, now=events.utcnow):
        self.now = now
        self.sources = []

    def _request(self, url, payload=None):
        started = self.now()
        with requests.request(
            "POST" if payload is not None else "GET",
            url,
            json=payload,
            timeout=(8, 20),
            allow_redirects=False,
            headers={
                "Cache-Control": "no-cache",
                "User-Agent": "GoalSafe-public-risk-evidence/1",
            },
            stream=True,
        ) as response:
            record = {
                "url": url,
                "method": payload["method"] if payload else "GET",
                "http_status": response.status_code,
                "fetched_at": self.now().isoformat(),
            }
            self.sources.append(record)
            if response.status_code == 429 and payload is not None:
                raise _RateLimited(response.headers.get("Retry-After"))
            if response.status_code != 200:
                raise ValueError("HTTP_" + str(response.status_code))
            record["http_date"] = response.headers.get("Date")
            record["age"] = response.headers.get("Age", "0")
            record["paginated"] = bool(response.links.get("next"))
            if record["paginated"]:
                raise ValueError("SOURCE_PAGINATION_INCOMPLETE")
            if not record["http_date"]:
                raise ValueError("SOURCE_DATE_MISSING")
            age = (self.now() - events.timestamp(record["http_date"])).total_seconds()
            record["max_cache_age_seconds"] = source_age_budget(url)
            if (
                not -30 <= age <= record["max_cache_age_seconds"]
                or not 0 <= int(record["age"]) <= record["max_cache_age_seconds"]
            ):
                raise ValueError("SOURCE_HTTP_STALE")
            body = bytearray()
            for chunk in response.iter_content(65536):
                body.extend(chunk)
                if len(body) > 5_000_000:
                    raise ValueError("SOURCE_OVERSIZE")
            if not 0 <= (self.now() - started).total_seconds() <= 60:
                raise ValueError("SOURCE_REQUEST_STALE")
            record["sha256"] = hashlib.sha256(body).hexdigest()
            return bytes(body)

    def fetch(self, url):
        if (
            url not in _ALLOWED_GET
            and not re.fullmatch(PDF_PATTERN, url)
            and not re.fullmatch(
                r"https://status\.circle\.com/api/v2/incidents/[a-z0-9]{12}\.json", url
            )
        ):
            raise ValueError("UNAPPROVED_SOURCE")
        return self._request(url)

    def rpc(self, url, method, params):
        """Retry only actual HTTP 429: <=3 attempts and <=5s cumulative sleep.

        Missing Retry-After uses 1s/2s backoff. Valid delta-seconds or HTTP-date
        is respected; malformed or over-budget values fail with HTTP_429.
        Every attempt retains the original URL, method and block parameters.
        """
        if url == BASE_SAFE_EXTRA:
            if method not in {"eth_chainId", "eth_getBlockByNumber"}:
                raise ValueError("NON_READ_ONLY_RPC")
        elif url not in (*ETH_RPCS, *BASE_RPCS) or method not in _METHODS:
            raise ValueError("NON_READ_ONLY_RPC")
        if not _valid_read_params(method, params):
            raise ValueError("MALFORMED_READ_RPC")
        payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        attempts = []
        waited = 0
        source_start = len(self.sources)
        # Three requests maximum, with at most five seconds of cumulative backoff.
        for index in range(3):
            try:
                body = self._request(url, payload)
                if attempts:
                    success = self.sources[-1]
                    del self.sources[source_start:]
                    success["retry_attempts"] = attempts
                    self.sources.append(success)
                break
            except _RateLimited as error:
                delay = _retry_delay(error.retry_after, index + 1, self.now())
                if index == 2 or delay is None or waited + delay > 5:
                    raise ValueError("HTTP_429") from error
                # Only a recovered throttle becomes nested audit history. Failures
                # stay in sources so an incomplete read remains fail-closed.
                attempts.append(self.sources[-1])
                time.sleep(delay)
                waited += delay
        else:
            raise ValueError("HTTP_429")
        data = decode(body)
        if data.get("jsonrpc") != "2.0" or data.get("id") != 1 or "error" in data:
            raise ValueError("RPC_INVALID_RESPONSE")
        return data["result"]


def fresh_time(value, now, max_age=None):
    stamp = events.timestamp(value)
    age = (now - stamp).total_seconds()
    if age < 0 or (max_age is not None and age > max_age):
        raise ValueError("SOURCE_TIMESTAMP_STALE_OR_FUTURE")
    return stamp


def block_record(
    value, now: datetime | Callable[[], datetime], max_age, reason, *, wait_for_head=False
):
    if not isinstance(value, dict):
        raise TypeError("BLOCK_MISSING")
    height, stamp = int(value["number"], 16), int(value["timestamp"], 16)
    if height <= 0 or not re.fullmatch(r"0x[0-9a-fA-F]{64}", value["hash"]):
        raise ValueError("BLOCK_INVALID")
    observed = now() if callable(now) else now
    age = observed.timestamp() - stamp
    if wait_for_head and callable(now) and -1 <= age < 0:
        # Base can expose the next integer-second head just before the host clock.
        # Wait once for this header, never refetch/chase latest or admit future data.
        time.sleep(-age)
        age = now().timestamp() - stamp
    if not 0 <= age <= max_age:
        raise ValueError(reason)
    return {
        "number": height,
        "hash": value["hash"],
        "timestamp": stamp,
        "age_seconds": age,
    }


def chain_health(urls, chain_id, rpc, now):
    heads, finals = [], []
    raw_heads, raw_finals = [], []
    lagged = False
    for url in urls:
        if int(rpc(url, "eth_chainId", []), 16) != chain_id:
            raise ValueError("CHAIN_ID_MISMATCH")
        if rpc(url, "eth_syncing", []) is not False:
            raise ValueError("CHAIN_SYNCING_OR_UNKNOWN")
        raw_head = rpc(url, "eth_getBlockByNumber", ["latest", False])
        raw_heads.append(raw_head)
        heads.append(
            block_record(
                raw_head,
                now,
                120,
                "CHAIN_HEAD_STALE",
                wait_for_head=chain_id == 8453,
            )
        )
        raw_final = rpc(url, "eth_getBlockByNumber", ["finalized", False])
        raw_finals.append(raw_final)
        try:
            final = block_record(
                raw_final, now, 1800 if chain_id == 8453 else 1200, "FINALITY_STALE"
            )
        except ValueError as error:
            if not (
                str(error) == "FINALITY_STALE"
                and chain_id == 8453
                and urls == BASE_RPCS
                and url == BASE_RPCS[0]
            ):
                raise
            # Only a well-formed, canonical, actually old tag qualifies. In
            # particular a future timestamp cannot trigger alternate evidence.
            final = _finality_header(raw_final, now, float("inf"))
            if final["age_seconds"] <= 1800:
                raise
            lagged = True
        finals.append(final)
    if lagged:
        return _recover_lagged_finalized(raw_finals, raw_heads, rpc, now)
    common = min(x["number"] for x in finals)
    pinned = [
        block_record(
            rpc(url, "eth_getBlockByNumber", [hex(common), False]),
            now,
            1800 if chain_id == 8453 else 1200,
            "FINALITY_STALE",
        )
        for url in urls
    ]
    if (
        any(x["number"] != common for x in pinned)
        or len({x["hash"] for x in pinned}) != 1
    ):
        raise ValueError("FINALITY_DISAGREEMENT")
    if any(
        final["number"] > head["number"] or final["timestamp"] > head["timestamp"]
        for final, head in zip(finals, heads, strict=True)
    ):
        raise ValueError("CHAIN_CHRONOLOGY_INVALID")
    return {
        "chain_id": chain_id,
        "providers": list(urls),
        "heads": heads,
        "finalized": finals,
        "common_finalized": pinned[0],
        "reasons": [],
    }


def _finality_header(raw, now, limit):
    """Recovery accepts only normalized canonical quantities and hashes."""
    row = block_record(raw, now, limit, "FINALITY_STALE")
    if (
        any(raw[k] != hex(row[k]) for k in ("timestamp", "number"))
        or row["timestamp"] <= 0
        or row["hash"] != row["hash"].lower()
    ):
        raise ValueError("BLOCK_INVALID")
    return row


def _recover_lagged_finalized(raw_finals, raw_heads, rpc, now):
    """Displace only proven PublicNode tag lag, never its canonical chain reads.

    Tenderly and Base must actually advertise fresh finalized tags. All three
    operators must agree on every checkpoint, including the displaced one.
    No safe/latest inference substitutes for finality, and token readers retain
    their original operators and safe checkpoint policy.
    """
    old = _finality_header(raw_finals[0], now, float("inf"))
    if old["age_seconds"] <= 1800:
        raise ValueError("FINALITY_STALE")
    if rpc(BASE_SAFE_EXTRA, "eth_chainId", []) != "0x2105":
        raise ValueError("CHAIN_ID_MISMATCH")
    raw_heads = [
        *raw_heads,
        rpc(BASE_SAFE_EXTRA, "eth_getBlockByNumber", ["latest", False]),
    ]
    raw_tags = [
        raw_finals[1],
        rpc(BASE_SAFE_EXTRA, "eth_getBlockByNumber", ["finalized", False]),
    ]
    tags = [_finality_header(raw, now, 1800) for raw in raw_tags]
    heads = [_finality_header(raw, now, 120) for raw in raw_heads]
    if any(old[k] >= tag[k] for tag in tags for k in ("number", "timestamp")):
        raise ValueError("FINALITY_STALE")
    if any(tag[k] > head[k] for tag in tags for head in heads for k in ("number", "timestamp")):
        raise ValueError("CHAIN_CHRONOLOGY_INVALID")
    ordered = sorted([old, *tags, *heads], key=lambda row: row["number"])
    for low, high in pairwise(ordered):
        if (
            # Consecutive Base heads can share one integer-second timestamp.
            low["number"] < high["number"] and low["timestamp"] > high["timestamp"]
        ) or (
            low["number"] == high["number"]
            and any(low[k] != high[k] for k in ("timestamp", "hash"))
        ):
            raise ValueError("CHAIN_CHRONOLOGY_INVALID")
    for row in (old, *tags):
        for url in (*BASE_RPCS, BASE_SAFE_EXTRA):
            raw = rpc(url, "eth_getBlockByNumber", [hex(row["number"]), False])
            other = _finality_header(raw, now, float("inf") if row is old else 1800)
            if any(other[k] != row[k] for k in ("number", "timestamp", "hash")):
                raise ValueError("FINALITY_DISAGREEMENT")
    # Numbered reads can be slow; sample one final clock for ALL observations.
    observed = now() if callable(now) else now
    heads = [_finality_header(raw, observed, 120) for raw in raw_heads]
    tags = [_finality_header(raw, observed, 1800) for raw in raw_tags]
    old = _finality_header(raw_finals[0], observed, float("inf"))
    return {
        "chain_id": 8453,
        "providers": [BASE_RPCS[1], BASE_SAFE_EXTRA],
        "heads": heads,
        "head_providers": [*BASE_RPCS, BASE_SAFE_EXTRA],
        "finalized": tags,
        "common_finalized": min(tags, key=lambda row: row["number"]),
        "displaced_finalized": {"provider": BASE_RPCS[0], "block": old},
        "reasons": [],
    }


def _header(raw, now, limit):
    row = block_record(raw, now, limit, "BASE_SAFE_STALE")
    if any(raw[k] != hex(row[k]) for k in ("timestamp", "number")) or not row["timestamp"]:
        raise ValueError("BLOCK_INVALID")
    return row


def _confirm_header(row, urls, rpc, now, limit):
    for url in urls:
        raw = rpc(url, "eth_getBlockByNumber", [hex(row["number"]), False])
        other = _header(raw, now, limit)
        if any(other[k] != row[k] for k in ("number", "timestamp", "hash")):
            raise ValueError("BASE_SAFE_DISAGREEMENT")
    return raw


def recover_lagged_safe(raw, rpc, now):
    """Only a canonical safe tag behind both finalized heights can be displaced."""
    old = _header(raw, now, float("inf"))
    if old["age_seconds"] <= 300:
        return None
    if rpc is None:
        rpc = PublicTransport(now).rpc
    health = chain_health(BASE_RPCS, 8453, rpc, now)
    if "displaced_finalized" in health:
        # Do not compose two exceptional recoveries: the existing safe-tag
        # recovery still requires fresh finalized tags from BOTH original RPCs.
        raise ValueError("FINALITY_STALE")
    _confirm_header(old, BASE_RPCS, rpc, now, float("inf"))
    for final in health["finalized"]:
        if any(old[k] >= final[k] for k in ("number", "timestamp")):
            raise ValueError("BASE_SAFE_STALE")
        _confirm_header(final, BASE_RPCS, rpc, now, 1800)
    if rpc(BASE_SAFE_EXTRA, "eth_chainId", []) != "0x2105":
        raise ValueError("CHAIN_ID_MISMATCH")
    pair = [BASE_RPCS[1], BASE_SAFE_EXTRA]
    tags = [_header(rpc(u, "eth_getBlockByNumber", ["safe", False]), now, 300) for u in pair]
    low, high = sorted(tags, key=lambda x: x["number"])
    if low["timestamp"] > high["timestamp"] or any(
        low[k] < final[k] for final in health["finalized"] for k in ("number", "timestamp")
    ):
        raise ValueError("CHAIN_CHRONOLOGY_INVALID")
    _confirm_header(high, pair, rpc, now, 300)
    # Return PublicRPC's primary representation for full-dict reorg checks.
    pinned = _confirm_header(low, (*pair, BASE_RPCS[0]), rpc, now, 300)
    return {"block": _header(pinned, now, 300), "providers": pair, "reasons": []}, pinned


def safe_block(urls, rpc, now):
    """Base token state must use a corroborated <=300s safe checkpoint."""
    safe = []
    for url in urls:
        raw = rpc(url, "eth_getBlockByNumber", ["safe", False])
        if urls == BASE_RPCS and url == BASE_RPCS[0]:
            recovered = recover_lagged_safe(raw, rpc, now)
            if recovered:
                return recovered[0]
        safe.append(block_record(raw, now, 300, "BASE_SAFE_STALE"))
    common = min(x["number"] for x in safe)
    pinned = [
        block_record(
            rpc(url, "eth_getBlockByNumber", [hex(common), False]),
            now,
            300,
            "BASE_SAFE_STALE",
        )
        for url in urls
    ]
    if (
        any(x["number"] != common for x in pinned)
        or len({x["hash"] for x in pinned}) != 1
    ):
        raise ValueError("BASE_SAFE_DISAGREEMENT")
    return {"block": pinned[0], "providers": list(urls), "reasons": []}


def component_scope(source, component, catalogue):
    """Only structured component metadata, never titles or free-text updates."""
    name = component["name"]
    by_id = {c["id"]: c for c in catalogue}
    parent = by_id.get(component.get("group_id"))
    if component.get("group_id") and parent is None:
        return "unknown"
    if parent and component["id"] not in parent.get("components", []):
        return "unknown"
    group = parent["name"] if parent else name
    if source == "base":
        if group == "Testnet" or name == "Bridge (Testnet)":
            return "out_of_scope"
        if group == "Mainnet" or name == "Bridge (Mainnet)":
            return "relevant"
        return "unknown"
    if source != "circle":
        return "unknown"
    if name in {"Circle Mint - Sandbox", "Circle CCTP - Sandbox"}:
        return "out_of_scope"
    if group == "Circle Testnet Faucet":
        return "out_of_scope"
    if group == "EURC" and name != "EURC":
        return "out_of_scope"
    if group == "USDC":
        match = re.fullmatch(r"USDC - ([A-Z ]+) - (Minting|Redeeming)", name)
        if match and match[1] in _OTHER_CIRCLE_CHAINS:
            return "out_of_scope"
        return "relevant"
    if group == "Circle Cross-Chain Transfer Protocol":
        match = re.fullmatch(r"([A-Z ]+) - Cross-Chain Minting and Burning", name)
        if match and match[1] in _OTHER_CIRCLE_CHAINS:
            return "out_of_scope"
        return "relevant"
    if group in {"Circle Mint", "Circle Mint APIs"}:
        return "relevant"
    return "unknown"


ALERT_WINDOW = events.ALERT_WINDOW


def inspect_status(source, data, now, *, fetch=None):
    fresh_time(data["page"]["updated_at"], now)
    if data["status"]["indicator"] not in {"none", "minor", "major", "critical"}:
        raise ValueError("STATUS_INDICATOR_UNKNOWN")
    components = data["components"]
    if (
        not isinstance(components, list)
        or not components
        or not isinstance(data["incidents"], list)
    ):
        raise ValueError("STATUS_COVERAGE_MISSING")
    by_id = {}
    result = {"reasons": [], "excluded_incidents": [], "issues": [], "components": []}
    for component in components:
        cid = events.required_text(component["id"])
        events.required_text(component["name"])
        updated = fresh_time(component["updated_at"], now)
        if cid in by_id or component["status"] not in _COMPONENT_STATES:
            raise ValueError("COMPONENT_INVALID")
        by_id[cid] = component
        scope = component_scope(source, component, components)
        if source == "circle" and component["status"] != "operational":
            reviewed = circle_scope.component_scope(component, components)["scope"]
            if reviewed == "out_of_scope" or scope == "out_of_scope":
                scope = reviewed
        result["components"].append(
            {
                "id": cid,
                "name": component["name"],
                "scope": scope,
                "status": component["status"],
            }
        )
        # Group rows aggregate children. Exclude only when every faulty child is
        # independently classified out of scope and the catalogue is consistent.
        if component["status"] != "operational":
            if source != "circle" and component.get("group"):
                children = [by for by in components if by.get("group_id") == cid]
                bad = [by for by in children if by["status"] != "operational"]
                if bad and all(
                    component_scope(source, by, components) == "out_of_scope"
                    for by in bad
                ):
                    scope = "out_of_scope"
            if (
                source in {"base", "circle"}
                and scope == "unknown"
                and now - updated >= ALERT_WINDOW
            ):
                if fresh_time(component["created_at"], now) > updated:
                    raise ValueError("COMPONENT_CHRONOLOGY_INVALID")
                result.setdefault("archived_components", []).append(cid)
                continue
            if scope != "out_of_scope":
                result["reasons"].append(
                    "COMPONENT_NOT_OPERATIONAL"
                    if scope == "relevant"
                    else "COMPONENT_SCOPE_UNRESOLVED"
                )
                result["issues"].append(
                    {"id": cid, "name": component["name"], "scope": scope}
                )
    required = {
        "base": {("Mainnet", "Block production"), ("Mainnet", "Public RPC API")},
        "circle": {
            ("USDC", "USDC - BASE - Minting"),
            ("USDC", "USDC - BASE - Redeeming"),
            ("USDC", "Minting"),
            ("USDC", "Redeeming"),
        },
    }[source]
    present = {
        (by_id[c["group_id"]]["name"], c["name"])
        for c in components
        if c.get("group_id") in by_id
        and component_scope(source, c, components) == "relevant"
    }
    result["missing_scope_components"] = [
        list(pair) for pair in sorted(required - present)
    ]
    if result["missing_scope_components"]:
        result["reasons"].append("STATUS_SCOPE_COVERAGE_MISSING")
    for incident in data["incidents"]:
        iid = events.required_text(incident["id"])
        status = incident["status"]
        if status not in _INCIDENT_STATES:
            raise ValueError("INCIDENT_STATUS_UNKNOWN")
        created = fresh_time(incident["created_at"], now)
        updated = fresh_time(incident["updated_at"], now)
        if created > updated:
            raise ValueError("INCIDENT_CHRONOLOGY_INVALID")
        if status in {"resolved", "postmortem"}:
            resolved = fresh_time(incident["resolved_at"], now)
            if not created <= resolved <= updated:
                raise ValueError("INVALID_RESOLUTION")
            continue
        affected = incident["components"]
        if not isinstance(affected, list):
            raise TypeError("INCIDENT_COMPONENTS_INVALID")
        scopes = [
            component_scope(source, by_id[c["id"]], components)
            if c["id"] in by_id
            else "unknown"
            for c in affected
        ]
        if (
            source in {"base", "circle"}
            and "relevant" not in scopes
            and now - updated >= ALERT_WINDOW
        ):
            result["excluded_incidents"].append(
                {"id": iid, "basis": "outside 24h window"}
            )
            continue
        if source == "circle" and fetch and re.fullmatch(r"[a-z0-9]{12}", iid):
            detail = decode(
                fetch(f"https://status.circle.com/api/v2/incidents/{iid}.json")
            )
            evidence = circle_scope.classify_incident(
                incident, detail.get("incident") if isinstance(detail, dict) else None
            )
            if evidence["scope"] == "out_of_scope":
                result["excluded_incidents"].append(evidence)
                continue
        if (
            source != "circle"
            and scopes
            and all(scope == "out_of_scope" for scope in scopes)
        ):
            result["excluded_incidents"].append(
                {
                    "id": iid,
                    "component_ids": [c["id"] for c in affected],
                    "basis": "official component catalogue",
                }
            )
        else:
            result["reasons"].append(
                "ACTIVE_INCIDENT"
                if "relevant" in scopes
                else "INCIDENT_SCOPE_UNRESOLVED"
            )
            result["issues"].append(
                {
                    "id": iid,
                    "component_ids": [c["id"] for c in affected],
                    "scopes": scopes,
                    "status": status,
                }
            )
    explained = any(c["status"] != "operational" for c in components) or any(
        i["status"] not in {"resolved", "postmortem"} for i in data["incidents"]
    )
    if data["status"]["indicator"] != "none" and not explained:
        result["reasons"].append("UNEXPLAINED_STATUS")
    return result


def price_evidence(fetch):
    data = decode(fetch(PRICE_URL))
    if data["error"] or set(data["result"]) != {"USDCUSD"}:
        raise ValueError("PRICE_PAIR_INVALID")
    row = data["result"]["USDCUSD"]
    ask, bid, last = (Decimal(row[key][0]) for key in ("a", "b", "c"))
    if not all(x.is_finite() and x > 0 for x in (ask, bid, last)) or bid > ask:
        raise ValueError("PRICE_INVALID")
    reasons = []
    if any(abs(x - 1) > Decimal("0.005") for x in (bid, ask, last)):
        reasons.append("USDC_DEPEG")
    return {
        "market": "Kraken USDC/USD",
        "bid": str(bid),
        "ask": str(ask),
        "last": str(last),
        "max_peg_deviation": "0.005",
        "reasons": reasons,
    }


def trade_freshness(fetch, now: datetime | Callable[[], datetime]):
    data = decode(fetch(PRICE_TRADES_URL))
    if data["error"] or set(data["result"]) != {"USDCUSD", "last"}:
        raise ValueError("PRICE_TRADE_INVALID")
    trades = data["result"]["USDCUSD"]
    if not trades:
        raise ValueError("PRICE_TRADE_MISSING")
    stamp = float(trades[-1][2])
    observed = now() if callable(now) else now
    if not 0 <= observed.timestamp() - stamp <= 300:
        raise ValueError("PRICE_TRADE_STALE")
    return {"last_trade_timestamp": stamp, "age_seconds": observed.timestamp() - stamp}


def reserve_evidence(fetch, now):
    page = fetch(TRANSPARENCY_URL).decode("utf-8")
    urls = {unescape(x) for x in re.findall(PDF_PATTERN, page)}
    candidates = []
    for url in urls:
        label = unquote(url.rsplit("/", 1)[-1])
        if label == "2022 EUROC_Circle Examination Report December 2022.pdf":
            continue
        match = re.fullmatch(
            r"(20\d\d) USDC(?: Circle Grant Thornton Report| Circle Examination Report| Examination Report) ([A-Za-z]+)(?: (\d{2}|20\d{2}))?(?: \(\d+\))?\.pdf",
            re.sub("[-_]", " ", label),
        )
        if not match or (match[3] and not match[1].endswith(match[3])):
            raise ValueError("USDC_INDEX_INVALID")
        try:
            month = datetime.strptime(match[2], "%B").month
        except ValueError as exc:
            raise ValueError("USDC_INDEX_INVALID") from exc
        period = (int(match[1]), month)
        if period > (now.year, now.month):
            raise ValueError("USDC_INDEX_FUTURE")
        candidates.append((period, url))
    if not candidates:
        raise ValueError("USDC_ATTESTATION_NOT_FOUND")
    period, url = max(candidates)
    if sum(p == period for p, _ in candidates) != 1:
        raise ValueError("USDC_INDEX_AMBIGUOUS")
    pdf = fetch(url)
    if not pdf.startswith(b"%PDF-"):
        raise ValueError("USDC_ATTESTATION_INVALID_PDF")
    result = circle_report.verify(pdf, url, now)
    if not result["backing_verified"]:
        result["reasons"].append("USDC_ATTESTATION_UNVERIFIED")
    return result


def inspect_advisories(data, now, *, repo=None):
    if not isinstance(data, list) or len(data) >= 100:
        raise ValueError("ADVISORY_COVERAGE_INCOMPLETE")
    result = {"reasons": [], "material_unresolved": [], "count": len(data)}
    for item in data:
        severity = item["severity"]
        if severity not in {"low", "medium", "high", "critical"}:
            raise ValueError("ADVISORY_SEVERITY_UNKNOWN")
        published = fresh_time(item["published_at"], now)
        updated = fresh_time(item["updated_at"], now)
        if published > updated or not isinstance(item["vulnerabilities"], list):
            raise ValueError("ADVISORY_METADATA_INVALID")
        if item["withdrawn_at"] is not None:
            if fresh_time(item["withdrawn_at"], now) < published:
                raise ValueError("ADVISORY_METADATA_INVALID")
            continue
        if severity in {"high", "critical"}:
            window = events.CRITICAL_WINDOW if severity == "critical" else ALERT_WINDOW
            if repo in ADVISORY_REPOS and now - updated >= window:
                result.setdefault("archived_ids", []).append(
                    events.required_text(item["ghsa_id"])
                )
                continue
            # A patch's existence alone is NOT verified deployment across validators.
            result["reasons"].append("SECURITY_ADVISORY_UNRESOLVED")
            result["material_unresolved"].append(
                {
                    "id": events.required_text(item["ghsa_id"]),
                    "severity": severity,
                    "published_at": item["published_at"],
                    "updated_at": item["updated_at"],
                    "checked_at": now.isoformat(),
                    "exposure": "unknown",
                    "patch_listed": bool(item["vulnerabilities"])
                    and all(
                        isinstance(v, dict)
                        and isinstance(v.get("patched_versions"), str)
                        and bool(v["patched_versions"].strip())
                        for v in item["vulnerabilities"]
                    ),
                    "affected_packages": item["vulnerabilities"],
                    "missing": "Verified deployed-version/exposure or explicit withdrawal evidence; "
                    "publication age and patch availability do not prove remediation.",
                }
            )
    return result


def token_evidence(rpc, block, subjects, fetch):
    identity = circle_identity.verify(decode(fetch(circle_identity.URL)), USDC_BASE)
    if not isinstance(subjects, (tuple, list)) or any(
        not isinstance(a, str)
        or not re.fullmatch(r"0x[0-9a-fA-F]{40}", a)
        or int(a, 16) == 0
        for a in subjects
    ):
        raise ValueError("BLACKLIST_SUBJECTS_INVALID")
    if len({a.lower() for a in subjects}) != len(subjects):
        raise ValueError("BLACKLIST_SUBJECTS_INVALID")
    results = []
    for url in BASE_RPCS:
        code = rpc(url, "eth_getCode", [USDC_BASE, block])
        if not isinstance(code, str) or not re.fullmatch(
            r"0x(?:[0-9a-fA-F]{2})+", code
        ):
            raise ValueError("USDC_CODE_MISSING")
        values = []
        for data in ["0x5c975abb"] + [
            "0xfe575a87" + a[2:].lower().zfill(64) for a in subjects
        ]:
            value = rpc(url, "eth_call", [{"to": USDC_BASE, "data": data}, block])
            if value not in ("0x" + "0" * 64, "0x" + "0" * 63 + "1"):
                raise ValueError("USDC_BOOLEAN_INVALID")
            values.append(int(value, 16))
        results.append(values)
    if results[0] != results[1]:
        raise ValueError("USDC_STATUS_DISAGREEMENT")
    reasons = []
    if results[0][0]:
        reasons.append("USDC_PAUSED")
    if any(results[0][1:]):
        reasons.append("USDC_SUBJECT_BLACKLISTED")
    if not subjects:
        reasons.append("USDC_BLACKLIST_SUBJECTS_MISSING")
    return {
        "network": "Base",
        "chain_id": 8453,
        "token": USDC_BASE,
        "identity": identity,
        "block": block,
        "paused": bool(results[0][0]),
        "subjects_checked": len(subjects),
        "blacklisted_count": sum(results[0][1:]),
        "reasons": reasons,
        "limitation": "Only supplied transfer participants; not all holders or future freezes.",
    }


def expired_checks(report, now):
    """Re-evaluate early observations after slower later public requests."""
    expired = []
    for name, value in report["checks"].items():
        samples = []
        if "error" in value:
            continue
        if name in {"ethereum", "base_chain"}:
            samples.extend((head["timestamp"], 120) for head in value["heads"])
            if name == "base_chain" and "displaced_finalized" in value:
                samples.extend((tag["timestamp"], 1800) for tag in value["finalized"])
            samples.append(
                (
                    value["common_finalized"]["timestamp"],
                    1200 if name == "ethereum" else 1800,
                )
            )
        elif name == "base_safe":
            samples.append((value["block"]["timestamp"], 300))
        elif name == "usdc_reserves" and value.get("backing_verified") is True:
            samples.append(
                (events.timestamp(value["measurement_at"]).timestamp(), 75 * 86400)
            )
        elif name == "cbbtc_reserves":
            samples.append((events.timestamp(value["measurement_at"]).timestamp(), cbbtc_por.MAX_AGE))
        elif name == "usdc_price":
            samples.append((value["last_trade_timestamp"], 300))
        if any(not 0 <= now.timestamp() - stamp <= budget for stamp, budget in samples):
            expired.append(name)
    for source in report["sources"]:
        age = (now - events.timestamp(source["fetched_at"])).total_seconds()
        try:
            budget = source_age_budget(source["url"])
            document_age = (now - events.timestamp(source["http_date"])).total_seconds()
            cache_age = int(source["age"])
            if (
                0 <= age <= 300
                and -30 <= document_age <= budget
                and 0 <= cache_age <= budget - age
            ):
                continue
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
            expired.append(source["url"])
            continue
        expired.append(source["url"])
    return expired


def cbbtc_evidence(fetch, now):
    return cbbtc_por.validate(decode(fetch(cbbtc_por.URL)), now)


def collect_mainnet(*, assets, subjects=(), fetch=None, rpc=None, now=events.utcnow):
    started = now()
    transport = PublicTransport(now)
    fetch = transport.fetch if fetch is None else fetch
    rpc = transport.rpc if rpc is None else rpc
    report = {
        "scope": {
            "network": "Base",
            "chain_id": 8453,
            "assets": list(assets),
            "advisory_repositories": list(ADVISORY_REPOS),
            "advisory_history": "All returned published repository advisories; no market-wide coverage",
            "blacklist_subjects_count": len(subjects),
        },
        "checks": {},
        "sources": transport.sources,
        "reason_codes": [],
        "reasons": [],
        "evaluated_at": started.isoformat(),
    }

    def check(name, run):
        try:
            value = run()
            report["checks"][name] = value
            for code in value["reasons"]:
                if code not in report["reason_codes"]:
                    report["reason_codes"].append(code)
                report["reasons"].append(
                    {"code": code, "detail": name, "event_id": None}
                )
            return value
        except Exception as exc:  # noqa: BLE001 -- untrusted public I/O boundary
            code = name.upper() + "_SOURCE_UNAVAILABLE"
            # Exceptions from our fixed transport have useful bounded reason strings;
            # arbitrary custom exception text is never included in executable decisions.
            detail = (
                str(exc)
                if type(exc) is ValueError and re.fullmatch(r"[A-Z0-9_]+", str(exc))
                else type(exc).__name__
            )
            report["checks"][name] = {"error": detail}
            report["reason_codes"].append(code)
            report["reasons"].append({"code": code, "detail": detail, "event_id": None})
            return None

    check("ethereum", lambda: chain_health(ETH_RPCS, 1, rpc, now))
    base = check("base_chain", lambda: chain_health(BASE_RPCS, 8453, rpc, now))
    safe = check("base_safe", lambda: safe_block(BASE_RPCS, rpc, now)) if base else None
    for name, url in STATUS_URLS.items():
        check(
            name + "_status",
            lambda name=name, url=url: inspect_status(
                name, decode(fetch(url)), now(), fetch=fetch
            ),
        )

    def prices():
        value = price_evidence(fetch)
        value.update(trade_freshness(fetch, now))
        return value

    check("usdc_price", prices)
    check("usdc_reserves", lambda: reserve_evidence(fetch, now()))
    if safe:
        check(
            "usdc_token",
            lambda: token_evidence(rpc, hex(safe["block"]["number"]), subjects, fetch),
        )
    else:
        check(
            "usdc_token",
            lambda: (_ for _ in ()).throw(ValueError("BASE_FINALITY_REQUIRED")),
        )
    for repo, url in zip(ADVISORY_REPOS, ADVISORY_URLS, strict=True):
        check(
            "advisory:" + repo,
            lambda url=url, repo=repo: inspect_advisories(
                decode(fetch(url)), now(), repo=repo
            ),
        )
    if "cbBTC" in assets:
        check("cbbtc_reserves", lambda: cbbtc_evidence(fetch, now()))
    if not 0 <= (now() - started).total_seconds() <= 300:
        report["reason_codes"].append("EVIDENCE_COLLECTION_STALE")
        report["reasons"].append(
            {
                "code": "EVIDENCE_COLLECTION_STALE",
                "detail": "Public checks exceeded 300s or clock moved backwards.",
                "event_id": None,
            }
        )
    report["evaluated_at"] = now().isoformat()
    report["expired_checks"] = expired_checks(
        report, events.timestamp(report["evaluated_at"])
    )
    if report["expired_checks"]:
        report["reason_codes"].append("SOURCE_DATA_EXPIRED")
        report["reasons"].append(
            {
                "code": "SOURCE_DATA_EXPIRED",
                "detail": "Early observations expired during collection.",
                "event_id": None,
            }
        )
    report["snapshot_id"] = events.snapshot_id(report)
    return report
