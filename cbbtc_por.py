"""Coinbase's issuer-reported cbBTC snapshot; NOT an independent audit.

No personal Coinbase account/redemption eligibility is required. Executable
secondary-market depth is checked independently by both OPEN financial gates.
"""

import re
from decimal import Decimal as D
from decimal import localcontext

import events

URL = "https://coinbase.com/cbbtc/proof-of-reserves.json"
BASE = "0xcbb7c0000ab88b473b1f5afd9ef808440eed33bf"
MAX_AGE = 3600


def require(ok):
    if not ok:
        raise ValueError("CBBTC_POR_INVALID")


def amount(row, currency, network=None):
    require(row["currency"] == {"name": currency})
    if network is not None:
        require(row["network"] == {"name": network})
    text = row["amount"]
    require(
        isinstance(text, str)
        and re.fullmatch(r"(?:0|[1-9][0-9]{0,15})(?:\.[0-9]{1,8})?", text) is not None
    )
    return D(text)


def validate(data, now):
    with localcontext() as ctx:
        ctx.prec = 100
        require(data["schema"] == "v1")
        measured = events.timestamp(data["lastUpdatedAt"])
        require(0 <= (now - measured).total_seconds() <= MAX_AGE)
        reserves = amount(data["reservesTotal"], "BTC", "bitcoin")
        issuance = amount(data["wrappedAssetsTotal"], "CBBTC")
        networks, addresses = set(), set()
        base = False
        total = D(0)
        require(
            isinstance(data["wrappedAssetsByNetwork"], list)
            and bool(data["wrappedAssetsByNetwork"])
        )
        for row in data["wrappedAssetsByNetwork"]:
            name = row["network"]["name"]
            require(isinstance(name, str) and bool(name) and name not in networks)
            networks.add(name)
            currency = row["currency"]
            require(
                currency["name"] == "CBBTC"
                and isinstance(currency["address"], str)
                and bool(currency["address"])
            )
            if name == "base" or row["network"].get("chainId") == "8453":
                require(
                    name == "base"
                    and row["network"] == {"name": "base", "chainId": "8453"}
                    and currency["address"].lower() == BASE
                )
                base = True
            total += amount(
                {"currency": {"name": currency["name"]}, "amount": row["amount"]},
                "CBBTC",
            )
        reserve_sum = D(0)
        require(
            isinstance(data["reserveAddresses"], list)
            and bool(data["reserveAddresses"])
        )
        for row in data["reserveAddresses"]:
            address = row["address"]
            require(
                isinstance(address, str) and bool(address) and address not in addresses
            )
            addresses.add(address)
            reserve_sum += amount(row["balance"], "BTC", "bitcoin")
        require(base and 0 < issuance == total <= reserves == reserve_sum)
        return {
            "reasons": [],
            "measurement_at": measured.isoformat(),
            "issuance_btc": str(issuance),
            "reserves_btc": str(reserves),
            "base_contract": BASE,
            "source": URL,
            "independent_audit": False,
            "personal_redemption_required": False,
        }
