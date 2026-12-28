"""Read-only Base ordinary EOA type-2, zero-value manager-call fee estimate.

API: estimate(call: dict[str, str], block: str, eth_usd: Decimal, *,
              rpc=None, spent_wei: int = 0) -> JSON-compatible dict.
call must contain exactly from/to/data. block is a canonical hex quantity at or
below the node's safe head; never latest/pending. rpc(method, params) is injectable.
Errors (including revert, unavailable historical estimation, malformed RPC and
reorg) propagate: there is no zero-fee fallback. No signing or broadcast exists.

L2 = estimateGas * (snapshot baseFee + current suggested priority fee).
L1 = GasPriceOracle.getL1FeeUpperBound(unsigned type-2 size envelope).
Operator = GasPriceOracle.getOperatorFee(estimateGas), not a hardcoded fork formula.
Budget comparison uses ceil(estimateGas * 1.2), 2*baseFee + tip, the same L1
bound and getOperatorFee(buffered gas). Limits: $0.01 and min(snapshot balance,
0.001 ETH - caller-supplied cumulative spent_wei). This is NOT a guarantee or an
execution permission. Caller must persist actual receipt expenditure (all three
fees), refresh ETH/USD and estimate again immediately before independent approval.
No spend ledger, reservation or signer is implemented here.

Size envelope: chain 8453, uint64 nonce/gas, uint256 fee fields, actual recipient
and calldata, zero value, empty access list; type byte and RLP prefixes included.
Oracle itself adds 68 signature bytes: do not add them twice. Not applicable to
deposits, contract creation, access lists, EIP-7702, AA/paymasters or value sends.
FastLZ upper bound is empirical (>99.99% historical coverage), not mathematical.
Future inclusion state, L1 fees, gas, priority suggestions and FX may change;
20% gas and 2x base fee are local policy cushions, not protocol guarantees.
The current priority suggestion is not historical/pinned. Safe data may lag.
No protection against a dishonest RPC; block-hash checks only detect consistency.
Addresses/calldata are sent to the public RPC but excluded from the report.

Official sources checked 2026-12-16:
https://docs.base.org/specifications/transactions/network-fees
https://docs.base.org/upgrades/fjord/predeploys
https://github.com/base/contracts/blob/main/src/L2/GasPriceOracle.sol
The last source selects Isthmus/Jovian operator formula on chain.
"""

import re
from decimal import Decimal, localcontext

import requests

import oracle_check as o

GPO = "0x420000000000000000000000000000000000000F"
TOTAL_BUDGET_WEI = 10**15
USD_LIMIT = Decimal("0.01")
READ_METHODS = frozenset(
    {
        "eth_chainId",
        "eth_getBlockByNumber",
        "eth_estimateGas",
        "eth_maxPriorityFeePerGas",
        "eth_getBalance",
        "eth_call",
    }
)


def public_rpc(method, params):
    """Fixed public endpoint; strictly read-only transport, no redirect or retry."""
    if method not in READ_METHODS:
        raise ValueError("read only")
    response = requests.post(
        o.RPC,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        },
        timeout=25,
        allow_redirects=False,
    )
    if response.status_code != 200:
        raise ValueError(f"RPC HTTP {response.status_code}")
    payload = response.json()
    if payload.get("id") != 1 or "error" in payload or "result" not in payload:
        # Do not echo provider errors: they can contain private calldata/addresses.
        raise ValueError("RPC rejected read")
    return payload["result"]


def quantity(value):
    if not isinstance(value, str) or not re.fullmatch(
        r"0x(?:0|[1-9a-f][0-9a-f]*)", value
    ):
        raise ValueError("noncanonical hex quantity")
    n = int(value, 16)
    if n >= 2**256:
        raise ValueError("quantity overflow")
    return n


def rlp(value):
    """Minimal unsigned type-2 envelope encoder; no signature material."""
    if isinstance(value, int):
        value = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if isinstance(value, list):
        body = b"".join(rlp(x) for x in value)
        offset = 192
    else:
        body = value
        if len(body) == 1 and body[0] < 128:
            return body
        offset = 128
    n = len(body)
    if n <= 55:
        return bytes([offset + n]) + body
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(size)]) + size + body


def header(rpc, block):
    row = rpc("eth_getBlockByNumber", [block, False])
    if not isinstance(row, dict) or not re.fullmatch(
        r"0x[0-9a-fA-F]{64}", row.get("hash", "")
    ):
        raise ValueError("invalid block header")
    quantity(row["number"])
    quantity(row["baseFeePerGas"])
    quantity(row["timestamp"])
    return row


def estimate(call, block, eth_usd, *, rpc=None, spent_wei=0):
    """Return decimal-string amounts plus snapshot-only budget verdict; see module API."""
    height = quantity(block)
    if not isinstance(call, dict) or set(call) != {"from", "to", "data"}:
        raise ValueError("expected exactly from/to/data")
    for key in ("from", "to"):
        o.address(call[key])
        if int(call[key], 16) == 0:
            raise ValueError("zero address")
    if not isinstance(call["data"], str) or not re.fullmatch(
        r"0x(?:[0-9a-fA-F]{2}){4,}", call["data"]
    ):
        raise ValueError("expected manager calldata including selector")
    if not isinstance(eth_usd, Decimal) or not eth_usd.is_finite() or eth_usd <= 0:
        raise ValueError("positive finite Decimal eth_usd required")
    if type(spent_wei) is not int or not 0 <= spent_wei <= TOTAL_BUDGET_WEI:
        raise ValueError("invalid cumulative expenditure")
    rpc = public_rpc if rpc is None else rpc
    if quantity(rpc("eth_chainId", [])) != 8453:
        raise ValueError("Base mainnet required")
    if height > quantity(header(rpc, "safe")["number"]):
        raise ValueError("block is above safe")
    snap = header(rpc, block)
    if quantity(snap["number"]) != height:
        raise ValueError("wrong block")
    gas = quantity(rpc("eth_estimateGas", [dict(call), block]))
    buffered_gas = (gas * 120 + 99) // 100
    if gas == 0 or buffered_gas >= 2**64:
        raise ValueError("invalid gas estimate")
    base = quantity(snap["baseFeePerGas"])
    tip = quantity(rpc("eth_maxPriorityFeePerGas", []))
    balance = quantity(rpc("eth_getBalance", [call["from"], block]))
    size = 1 + len(
        rlp(
            [
                8453,
                2**64 - 1,
                2**256 - 1,
                2**256 - 1,
                2**64 - 1,
                bytes.fromhex(call["to"][2:]),
                0,
                bytes.fromhex(call["data"][2:]),
                [],
            ]
        )
    )

    def oracle(signature, n):
        data = "0x" + o.digest(signature.encode())[:8] + format(n, "064x")
        return o.words(rpc("eth_call", [{"to": GPO, "data": data}, block]), 1)[0]

    l1 = oracle("getL1FeeUpperBound(uint256)", size)
    operator = oracle("getOperatorFee(uint256)", gas)
    budget_operator = oracle("getOperatorFee(uint256)", buffered_gas)
    l2 = gas * (base + tip)
    total = l2 + l1 + operator
    budget = buffered_gas * (2 * base + tip) + l1 + budget_operator
    if header(rpc, block)["hash"] != snap["hash"]:
        raise ValueError("block hash changed")
    remaining = TOTAL_BUDGET_WEI - spent_wei
    with localcontext() as ctx:
        ctx.prec = max(120, len(eth_usd.as_tuple().digits) + 100)
        total_usd = Decimal(total).scaleb(-18) * eth_usd
        budget_usd = Decimal(budget).scaleb(-18) * eth_usd
        within = budget_usd <= USD_LIMIT and budget <= min(balance, remaining)
    return {
        "chain_id": 8453,
        "block": block,
        "block_hash": snap["hash"],
        "block_timestamp": quantity(snap["timestamp"]),
        "gas_estimate": gas,
        "buffered_gas": buffered_gas,
        "base_fee_per_gas_wei": str(base),
        "priority_fee_per_gas_wei": str(tip),
        "unsigned_tx_size_envelope": size,
        "l2_fee_wei": str(l2),
        "l1_fee_upper_bound_wei": str(l1),
        "operator_fee_wei": str(operator),
        "total_fee_wei": str(total),
        "budget_operator_fee_wei": str(budget_operator),
        "budget_fee_wei": str(budget),
        "total_fee_usd": str(total_usd),
        "budget_fee_usd": str(budget_usd),
        "eth_usd": str(eth_usd),
        "operator_balance_wei": str(balance),
        "spent_wei": str(spent_wei),
        "remaining_budget_wei": str(remaining),
        "operation_limit_usd": "0.01",
        "total_budget_wei": str(TOTAL_BUDGET_WEI),
        "l1_fee_method": "getL1FeeUpperBound(uint256)",
        "sources": [
            "https://docs.base.org/specifications/transactions/network-fees",
            "https://docs.base.org/upgrades/fjord/predeploys",
            "https://github.com/base/contracts/blob/main/src/L2/GasPriceOracle.sol",
        ],
        "within_budget_at_snapshot": within,
        "guaranteed": False,
        "execution_authorized": False,
        "limitations": [
            "empirical L1 size bound, not a guarantee",
            "future state, fees and FX may change",
            "priority suggestion is current, not block-pinned",
            "caller must supply cumulative actual fees and fresh ETH/USD",
            "ordinary zero-value type-2, empty access list only",
        ],
    }
