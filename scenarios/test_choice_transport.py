"""Synthetic selector contracts only; no provider, files, keys or chain calls."""
import copy
import json
import unittest
from decimal import Decimal
from unittest.mock import patch

import ai_choice as choice
import ai_client as client


def option(index, pair, action="RECENTER", amount=3):
    btc = pair == "USDC/cbBTC"
    return {
        "index": index, "action": action,
        "market": {"pair": pair, "depth_usd": 123456.123456,
                   "fee_yield_per_day": None if action == "CLAIM" else ".00123456789",
                   "fee_ppm": 500, "current_tick": -69081 if btc else -200312,
                   "tick_lower": -69100 if btc else -200400,
                   "tick_upper": -68900 if btc else -200200,
                   "eth_price_usd": 3000,
                   "tick_history": {"tick": -69081 if btc else -200312,
                                    "dtick": [-2, 0, 0], "at": 1800000000,
                                    "ds": [-3600, -1800, 0]}},
        "economics": {"cost_upper_usd": ".00500001",
                      **({"claim_min_usd": ".10000001"} if action == "CLAIM" else {})},
        "risk": {"status_sources_complete": True, "ignored_events": 0,
                 "ethereum_48h": "quiet", "usdc_usd": 1,
                 "usdc_reserves_checked": True, "cbBTC_reserves_checked": btc,
                 "advisory_sources": 4,
                 "fundamentals": {"scope": "EUB" if btc else "EU", "evaluated_at": 1800000000,
                                  "fetched_at": 1799999995, "usdc_measured_at": 1795000000,
                                  "btc_measured_at": 1799999900 if btc else None,
                                  "checks": [True, True, True, True, True, True, True if btc else None]}},
        "validity": {"checked_at": 1800000000, "expires_at": 1800000060},
        "size": {"new_principal_usdc": amount if action == "OPEN" else 0,
                 "reused_principal_cap_usd": "10.1234567890123456789",
                 "swap_usdc": amount if action == "RECENTER" else None,
                 "swap_min_raw": str(int(Decimal(str(amount)) * (999999 if btc else 999999999999999)))
                 if action == "RECENTER" else None,
                 "reserve_usdc": 10,
                 "post_free_tokens": {"ETH": "0.000123456789012345" if not btc else "0",
                                      "USDC": str(Decimal(30) - Decimal(str(amount)) + Decimal(".123456")),
                                      "cbBTC": "0.00001234" if btc else "0"}},
    }


def request(options):
    return {"nonce": "a" * 32, "features": {
        "as_of": 1800000000, "options": options,
        "portfolio": {"principal_usd": 50, "weights": {"ETH": .2, "USDC": .6, "cbBTC": .2},
                      "free_usd": {"ETH": 0, "USDC": 30, "cbBTC": 0},
                      "lp_principal_usd": 20, "position_count": 1,
                      "unclaimed_fees_usd": None}},
        "history": {"decisions": [], "execution_results": None}}


def decode_rows(wire):
    """Independent decoder of the documented lossless format."""
    if 'F' in wire:
        names, values = wire['S']
        rows = [dict(zip(names.split(','), values)) for _ in range(wire['N'])]
        for names, indices, values in wire['F']:
            keys = names.split(',')
            for i, row in enumerate(rows):
                start = int(indices[i],16)*len(keys)
                row.update(zip(keys,values[start:start+len(keys)]))
    elif "G" not in wire:
        return [{k: client._column_cell(v, i) for k, v in wire["O"].items()}
                for i in range(wire["N"])]
    else:
        rows = [dict(wire["S"]) for _ in range(wire["N"])]
        for names, indices, values in wire["G"]:
            for i, row in enumerate(rows):
                row.update(zip(names.split(","), values[int(indices[i], 16)]))
    for row in rows:
        for raw,key,digits in (('postE18','postE',18),('postU6','postU',6),('postB8','postB',8)):
            if raw in row:
                def unscale(value):
                    if isinstance(value,list):return [unscale(x) for x in value]
                    return None if value is None else str(Decimal(str(value)).scaleb(-digits))
                row[key]=unscale(row.pop(raw))
    aliases = {"E$": "ETH$", "U$": "USDC$", "advSrc#": "advisories", "ign#": "ignored",
               "news48": "news48h", "newU": "newUSDC", "swapU": "swapUSDC",
               "resU": "reserveUSDC", "postE": "postETH", "postU": "postUSDC",
               "postB": "postBTC", "Ures": "USDCres", "Bres": "BTCres",
               "uOnly": "unsignedOnly"}
    return [{aliases.get(k, k): v for k, v in row.items()} for row in rows]


class Transport(unittest.TestCase):
    def setUp(self):
        import socket
        network = patch.object(socket.socket, "connect", side_effect=AssertionError("network forbidden"))
        network.start()
        self.addCleanup(network.stop)

    def pack(self, data):
        return client.wire_request(json.dumps(data))

    def decode(self, wire):
        return decode_rows(wire)









if __name__ == "__main__":
    unittest.main()
