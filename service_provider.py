"""Production read-only Base servicing evidence, not execution permission.

CLAIM net proceeds are manager balance deltas AFTER claimFees, never its gross
return/event/feeGrowth.
A single eth_simulateV1 block executes the fixed operation then complete position
and asset reads in that same state, without state overrides. Native ETH is read through
bytecode-pinned Multicall3.getEthBalance, not inferred from transfer logs.

RECENTER uses the same decision forecast semantics as entry: pinned historical
fee growth INSIDE a continuously initialized subrange of the proposed range
(or the exact range where available), net of manager protocol charges,
liquidity dilution and observed inventory-value movement. The weakest sampled
interval determines carry; missing/non-comparable evidence yields zero. This is
an empirical forecast, never a guaranteed future return or collected-fee carry.
Separate same-parent CLAIM simulation establishes net retained fees for the same
salt. Actual child-block openedAt/number/time are returned unchanged; independent
mandate and reconciliation must validate them and retained fees separately.

Trust: explicit authenticated identities from the runner, pinned existing project
clone/oracle/permissions/allowlist checks, and fixed project Base endpoints
(mainnet.base.org state; base-rpc.publicnode.com bounded logs, as entry already uses).
RPC consistency is not a cryptographic proof against a dishonest endpoint. Public
risk remains the separate independent mandate gate; risk_stop=False here means
no additional provider-local veto, NOT a news/network/security attestation.
All failures produce incomplete evidence for the affected operation. Initial
multi-position collection can omit an unavailable claim only when fresh sibling
pool economics still establish the shared portfolio controls; shared snapshot,
permission, oracle, geometry or economics failures remain fail-closed. Aggregated
costs retain each operation's own ceiling; the envelope maximum is summary only.
No keys, files, discovery, signing,
broadcast, endpoint configuration, fee fallback or write RPC is available here.
"""

import json
import re
import time
from copy import deepcopy
from dataclasses import replace
from decimal import Context, localcontext
from decimal import Decimal as D
from fractions import Fraction

import requests

import controller
import decision
import depth
import dispatch
import entry
import fee_budget
import forecast_ranges
import inventory
import oracle_check as oc
import portfolio
import preflight
import reconciliation as rec
import service_mandate
import servicing
import valuation

RPC_URL = "https://mainnet.base.org"
MULTICALL = "0xca11bde05977b3631167028862be2a173976ca11"
# Runtime (3808 bytes) from the published deployment init code's CODECOPY(32,3808).
# https://github.com/mds1/multicall3/blob/b667d67ecfa5361a81e8f110234ce242613b0012/README.md
# Base deployment is listed at the same commit in deployments.json. Only the
# audited-by-inspection getEthBalance(address) view is used; never aggregate/write.
MULTICALL_CODE_HASH = "d5c15df687b16f2ff992fc8d767b4216323184a2bbc6ee2f9c398c318e770891"
ASSETS = (oc.ZERO, rec.USDC, valuation.TOKENS["cbBTC"], valuation.TOKENS["USDT"])
GAS_LIMIT = 2_000_000
PREVIEW_SECONDS = 6
READ_METHODS = preflight.READ_METHODS | {"eth_simulateV1", "eth_getLogs"}


def require(ok, code):
    if not ok:
        raise ValueError(code)


def data(signature, *args):
    return (
        "0x"
        + oc.digest(signature.encode())[:8]
        + "".join(format(n, "064x") for n in args)
    )


def _code_hash(raw):
    require(
        isinstance(raw, str) and re.fullmatch(r"0x(?:[0-9a-fA-F]{2})+", raw),
        "SERVICE_HELPER_CODE_MISSING",
    )
    return oc.digest(bytes.fromhex(raw[2:]))


def _pinned_reader(rpc, manager, head):
    # Only the allowlist and time grid are common to both pools. No state,
    # quote, simulation or authorization survives a call to the provider.
    read = controller._planner(rpc)
    pools, history = read._pools, read._history
    bound = deepcopy(head)
    registry = grid = None

    def registered(owner, pin):
        nonlocal registry
        require(owner == manager and pin == entry._pin(bound), "SERVICE_PIN_CHANGED")
        if registry is None:
            registry = pools(owner, pin)
        return deepcopy(registry)

    def headers(current):
        nonlocal grid
        require(current == bound, "SERVICE_PIN_CHANGED")
        if grid is None:
            grid = history(current)
        return deepcopy(grid)

    read._pools, read._history = registered, headers
    return read


class ServiceProvider:
    """Identity-bound provider; injected rpc is the result-only read transport.

    Owns a session only when rpc is omitted. Construction is lazy (recovery needs
    no network evidence). Every invocation independently recollects economics and
    simulates its fixed call. Only hash-pinned state reads are reused, same head
    and identities, for at most 60 monotonic seconds from acquisition; canonical
    headers/log fences, fee quotes, claim amounts and simulations are never cached.
    """

    def __init__(self, manager, operator, *, rpc=None, clock=preflight.unix_time,
                 snapshot_cache=False):
        self.manager, self.operator = oc.address(manager), oc.address(operator)
        require(
            self.manager not in (oc.ZERO, inventory.IMPLEMENTATION)
            and self.operator not in (oc.ZERO, self.manager),
            "SERVICE_IDENTITY_INVALID",
        )
        self.clock = clock
        self.session = None
        self.transport = rpc
        self.reason_codes = []
        self._preview_deadline = None
        self._read_cache = None
        self._snapshot_reads = {}
        self._snapshot_scope = None
        self._snapshot_started = 0.0
        self._reuse_snapshot = snapshot_cache

    def close(self):
        self._snapshot_reads.clear()
        self._snapshot_scope = None
        if self.session is not None:
            self.session.close()
            self.session = None

    def _rpc(self, method, params):
        # Only successful hash-pinned values, within one 60-second same-pin
        # collection scope. Canonical fences, fees and simulations remain live.
        immutable = (
            self._read_cache is not None
            and 0 <= time.monotonic() - self._snapshot_started < 60
            and method in {"eth_call", "eth_getCode", "eth_getBalance"}
            and len(params) == 2 and isinstance(params[-1], dict)
            and params[-1].get("requireCanonical") is True
            and re.fullmatch(r"0x[0-9a-fA-F]{64}", params[-1].get("blockHash", ""))
        )
        if not immutable:
            return self._request(method, params)
        key = json.dumps([method, params], sort_keys=True)
        if key not in self._read_cache:
            self._read_cache[key] = deepcopy(self._request(method, params))
        return deepcopy(self._read_cache[key])

    def _request(self, method, params):
        require(method in READ_METHODS, "SERVICE_NON_READ_RPC")
        timeout = (8, 20)
        if self._preview_deadline is not None:
            left = self._preview_deadline - time.monotonic()
            require(left > 0, "SERVICE_PREVIEW_TIMEOUT")
            timeout = (min(left / 2, 1.5), left / 2)
        if self.transport is not None:
            return self.transport(method, deepcopy(params))
        if self.session is None:
            self.session = requests.Session()
            self.session.trust_env = False
        try:
            response = self.session.post(
                "https://base-rpc.publicnode.com"
                if method == "eth_getLogs"
                else RPC_URL,
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
                timeout=timeout,
                allow_redirects=False,
                headers={"Cache-Control": "no-cache"},
            )
            require(response.status_code == 200, "SERVICE_RPC_HTTP_FAILURE")
            body = response.json()
        except (requests.RequestException, ValueError, TypeError):
            raise ValueError("SERVICE_RPC_UNAVAILABLE") from None
        require(
            isinstance(body, dict)
            and body.get("jsonrpc") == "2.0"
            and type(body.get("id")) is int
            and body["id"] == 1,
            "SERVICE_RPC_INVALID_RESPONSE",
        )
        if "error" in body:
            code = (
                body["error"].get("code") if isinstance(body["error"], dict) else None
            )
            error = body['error'] if isinstance(body['error'], dict) else {}
            rejected = error.get('data')
            import topup

            if topup.off_reference_rpc_error(method, params, error):
                raise ValueError('SERVICE_TOPUP_POSITION_OFF_REFERENCE')
            if (method in {'eth_call', 'eth_estimateGas'} and code == 3
                    and isinstance(rejected, str)
                    and re.fullmatch(r'0x[0-9a-fA-F]{72}', rejected)
                    and rejected[:10].lower() == '0x' + oc.digest(b'SwapMinOut(bytes32)')[:8]):
                raise ValueError('SERVICE_SWAP_MIN_OUT_REVERT')
            raise ValueError(
                "SERVICE_SIMULATE_METHOD_UNAVAILABLE"
                if method == "eth_simulateV1" and code == -32601
                else "SERVICE_RPC_REJECTED_READ"
            )
        require("result" in body, "SERVICE_RPC_INVALID_RESPONSE")
        return body["result"]

    def __call__(self, *, manager, operator, head, now, calldata=None):
        self.reason_codes = []
        incomplete = {"complete": False, "reason_codes": []}
        try:
            with localcontext(Context(prec=200)):
                result = self._collect(manager, operator, head, now, calldata)
            if not result["complete"]:
                self.reason_codes = list(result["reason_codes"])
            return result
        except (
            ValueError,
            KeyError,
            TypeError,
            ArithmeticError,
            OSError,
            StopIteration,
            requests.RequestException,
        ) as exc:
            # Never serialize raw RPC exceptions, identities or calldata.
            code = (
                str(exc)
                if isinstance(exc, ValueError)
                else "SERVICE_EVIDENCE_UNAVAILABLE"
            )
            if not re.fullmatch(r"SERVICE_[A-Z_]+", code):
                code = "SERVICE_EVIDENCE_UNAVAILABLE"
            self.reason_codes = [code]
            incomplete["reason_codes"] = list(self.reason_codes)
            return incomplete

    def _canonical(self, head):
        row = self._rpc("eth_getBlockByNumber", [head["number"], False])
        require(
            isinstance(row, dict)
            and all(
                row.get(k) == head[k]
                for k in ("number", "hash", "timestamp", "baseFeePerGas")
            ),
            "SERVICE_PIN_CHANGED",
        )

    def _collect(self, manager, operator, head, now, calldata):
        require(isinstance(head, dict), 'SERVICE_EVIDENCE_UNAVAILABLE')
        scope = (manager, operator, head.get('number'), head.get('hash'), id(self.transport))
        started = time.monotonic()
        if (not self._reuse_snapshot or scope != self._snapshot_scope
                or not 0 <= started-self._snapshot_started < 60):
            self._snapshot_reads = {}
            self._snapshot_scope = scope
            self._snapshot_started = started
        self._read_cache = self._snapshot_reads.copy()
        try:
            result = self._collect_bound(manager, operator, head, now, calldata)
            self._snapshot_reads = (self._read_cache if isinstance(result, dict)
                and result.get('complete') is True and len(self._read_cache) <= 4096 else {})
            return result
        except BaseException:
            self._snapshot_reads = {}
            raise
        finally:
            self._read_cache = None

    def _collect_bound(self, manager, operator, head, now, calldata, _salt=None, snapshot=None, read=None):
        require(
            manager == self.manager and operator == self.operator,
            "SERVICE_IDENTITY_MISMATCH",
        )
        valuation._head_valid(head)
        require(
            type(now) is int
            and type(self.clock()) is int
            and 0 <= self.clock() - now <= 60
            and 0 <= now - int(head["timestamp"], 16) <= 120,
            "SERVICE_EVIDENCE_STALE",
        )
        require(
            fee_budget.quantity(self._rpc("eth_chainId", [])) == 8453,
            "SERVICE_WRONG_CHAIN",
        )
        self._canonical(head)
        pin = {"blockHash": head["hash"], "requireCanonical": True}
        if snapshot is None:
            read = _pinned_reader(self._rpc, manager, head)
            inv, value = service_mandate.snapshot(self._rpc, read, manager, operator, head)
        else:
            # Local to this discovery call. No reuse across admission or refresh.
            inv, value = deepcopy(snapshot)
            require(
                calldata is None and _salt is not None
                and inv["block_hash"] == value["block_hash"] == head["hash"],
                "SERVICE_PIN_CHANGED",
            )
        if calldata is None and _salt is None and len(inv["positions"]) > 1:
            reports, unavailable = [], []
            for row in inv["positions"]:
                try:
                    reports.append(
                        self._collect_bound(
                            manager, operator, head, now, None, row["salt"], (inv, value), read
                        )
                    )
                except (
                    ValueError,
                    KeyError,
                    TypeError,
                    ArithmeticError,
                    OSError,
                    StopIteration,
                    requests.RequestException,
                ):
                    # No proceeds/permit is invented for the failed operation.
                    # Still require real sibling economics for shared risk gates.
                    models, _ = self._economics(
                        read, manager, head, row, value, D(".01")
                    )
                    unavailable.extend(models)
            require(reports, "SERVICE_EVIDENCE_UNAVAILABLE")
            result = deepcopy(reports[0])
            result["complete"] = all(r["complete"] for r in reports)
            result["reason_codes"] = sorted(
                {c for r in reports for c in r["reason_codes"]}
            )
            cost = max(r["total_cost_upper_usd"] for r in reports)
            result["claims"] = {s: c for r in reports for s, c in r["claims"].items()}
            result["pools"] = [p for r in reports for p in r["pools"]] + unavailable
            result["total_cost_upper_usd"] = cost
            self._canonical(head)
            require(0 <= self.clock() - now <= 60, "SERVICE_EVIDENCE_STALE")
            return result
        import topup

        if topup.is_call(calldata):
            import topup_evidence

            return topup_evidence.collect(self,manager,operator,head,now,calldata,inv,value,read)
        salt = (
            "0x" + calldata[10:74]
            if calldata is not None
            else _salt or inv["positions"][0]["salt"]
        )
        row = next(r for r in inv["positions"] if r["salt"] == salt)
        pair = (row["currency0"], row["currency1"])
        context, position = (
            servicing._context(manager, operator, inv),
            servicing._position(row),
        )
        claim_plan = servicing.maintenance.build_claim_fees(
            context, position, salt=row["salt"]
        )
        claim_data = servicing.maintenance.build_call(claim_plan)["data"]
        selected = claim_data if calldata is None else calldata
        action = "CLAIM" if selected == claim_data else "RECENTER"
        plan = service_mandate.decode(
            {"action": action, "calldata": selected, "principal": 0},
            inv,
            manager,
            operator,
        )
        # Do not let a dishonest helper fabricate native net fees.
        require(
            _code_hash(self._rpc("eth_getCode", [MULTICALL, pin]))
            == MULTICALL_CODE_HASH,
            "SERVICE_HELPER_CODE_MISMATCH",
        )
        before = self._balances(manager, pin)
        require(
            all(
                before[valuation.TOKENS[s]] == int(a["free_raw"])
                for s, a in value["assets"].items()
            ),
            "SERVICE_BALANCE_MISMATCH",
        )
        eth_price = D(value["assets"]["ETH"]["price_usd"])
        # Same fixed call, hash-pinned even at the latest refresh boundaries.
        # dispatch.cap adds the controller's 2x L1/operator and 2% FX cushions;
        # fee_budget.estimate alone is safe-only and omits those extra cushions.
        cost, cost_usd = self._fees(
            {"from": operator, "to": manager, "data": selected}, head, eth_price
        )
        require(
            cost["block_hash"] == head["hash"]
            and 0 < cost["buffered_gas"] <= GAS_LIMIT,
            "SERVICE_FEE_PIN_OR_GAS_INVALID",
        )
        simulation, used = self._simulate(head, selected, row, inv["positions"])
        require(used <= cost["buffered_gas"], "SERVICE_SIMULATION_EXCEEDS_GAS_BOUND")
        if action == "RECENTER":
            claim_simulation, claim_used = self._simulate(
                head, claim_data, row, inv["positions"]
            )
            require(claim_used <= GAS_LIMIT, "SERVICE_SIMULATION_EXCEEDS_GAS_BOUND")
            require(
                all(
                    claim_simulation[k] == simulation[k]
                    for k in ("simulated_block", "simulated_timestamp")
                ),
                "SERVICE_CLAIM_SIMULATION_CHILD_MISMATCH",
            )
        else:
            claim_simulation = simulation
        rec._unchanged_positions(inv["positions"], claim_simulation["positions"])
        require(
            all(
                claim_simulation["balances"][a] == before[a]
                for a in set(ASSETS) - set(pair)
            ),
            "SERVICE_UNRELATED_ASSET_CHANGED",
        )
        proceeds = tuple(claim_simulation["balances"][a] - before[a] for a in pair)
        require(all(n >= 0 for n in proceeds), "SERVICE_NEGATIVE_CLAIM_PROCEEDS")
        retained = dict(zip(pair, proceeds))
        band = None
        if action == "CLAIM":
            loss = D(0)  # Proven unchanged principal and no debited manager asset.
        else:
            # Legacy recenter retains openedAt; full-burn move recreates the salt.
            lo, hi, *_, floor = plan.params
            band = (lo, hi)
            new = next(r for r in simulation["positions"] if r["salt"] == row["salt"])
            require(
                (new["tick_lower"], new["tick_upper"]) == (lo, hi)
                and int(new["liquidity"]) >= floor
                and new["opened_at"] == (int(simulation["simulated_timestamp"], 16)
                                          if len(plan.params) == 9 else row["opened_at"]),
                "SERVICE_RECENTER_POSTSTATE_INVALID",
            )
            if plan.params[3]:
                import recenter_swap

                if len(plan.params) == 9:
                    import capped_recenter

                    capped_recenter.check_caps(plan, row, new, value, simulation)
                fresh_limit = recenter_swap.refresh_quote(read, manager, head, row, plan)
                _, _, _, loss = recenter_swap.accounting(
                    plan, row, new, before, simulation["balances"], value, retained, simulation,
                    price_limit=fresh_limit)
            else:
                loss = self._loss(row, new, before, simulation["balances"], value, retained)
        total = cost_usd + loss
        if action == "RECENTER" and plan.params[3]:
            total = recenter_swap.cost_bound(
                plan.params[3], plan.params[5], pair, value, cost_usd, loss)
        require(
            total.is_finite() and 0 < total <= D(".01"), "SERVICE_ALL_IN_COST_EXCEEDED"
        )
        pools, forecast = self._economics(read, manager, head, row, value, total, band)
        for sibling in inv["positions"]:
            if _salt is None and sibling["salt"] != row["salt"]:
                models, _ = self._economics(read, manager, head, sibling, value, total)
                pools.extend(models)
        self._canonical(head)
        require(0 <= self.clock() - now <= 60, "SERVICE_EVIDENCE_STALE")
        claims = {
            row["salt"]: {
                "block": int(head["number"], 16),
                "block_hash": head["hash"],
                "salt": row["salt"],
                "verified": True,
                "source": "pinned_claim_proceeds",
                "fees_raw_lower": proceeds,
                "total_cost_upper_usd": total,
            }
        }
        reasons = (
            []
            if action == "CLAIM" or pools[0].fee_yield_per_day > 0
            else [
                "SERVICE_RECENTER_CARRY_UNPROVEN",
                *forecast["reason_codes"],
            ]
        )
        return {
            "chain_id": 8453,
            "manager": manager,
            "operator": operator,
            "block_hash": head["hash"],
            "checked_at": now,
            "expires_at": now + 60,
            "complete": not reasons,
            "risk_stop": False,
            "policy": entry.POLICY,
            "pools": pools,
            "claims": claims,
            "total_cost_upper_usd": total,
            "gas_cost_upper_usd": cost_usd,
            "simulation": simulation,
            "retained_fees_raw": retained,
            "reason_codes": reasons,
            "forecast_evidence": forecast,
            "limitations": [
                "historical comparable forecast, not guaranteed future carry",
                "child-block simulation, not same-timestamp eth_call",
                "empirical L1 size bound; inclusion fees may change",
            ],
        }

    def _fees(self, call, head, eth_price):
        """Pinned current quote; no fake safe header at latest refresh.

        Same unsigned size envelope and gas cushion as fee_budget, then the real
        controller's dispatch.cap. Journal expenditure remains controller-owned;
        remaining_budget here is only the absolute policy cap, not a spend ledger.
        """
        pin = entry._pin(head)
        gas = fee_budget.quantity(self._rpc("eth_estimateGas", [call, pin]))
        buffered = (gas * 120 + 99) // 100
        require(0 < gas <= buffered <= GAS_LIMIT, "SERVICE_FEE_PIN_OR_GAS_INVALID")
        tip = fee_budget.quantity(self._rpc("eth_maxPriorityFeePerGas", []))
        balance = fee_budget.quantity(self._rpc("eth_getBalance", [self.operator, pin]))
        size = 1 + len(
            fee_budget.rlp(
                [
                    8453,
                    2**64 - 1,
                    2**256 - 1,
                    2**256 - 1,
                    2**64 - 1,
                    bytes.fromhex(self.manager[2:]),
                    0,
                    bytes.fromhex(call["data"][2:]),
                    [],
                ]
            )
        )

        def oracle(signature, n):
            return oc.words(
                self._rpc(
                    "eth_call",
                    [
                        {"to": fee_budget.GPO, "data": data(signature, n)},
                        pin,
                    ],
                ),
                1,
            )[0]

        quote = {
            "chain_id": 8453,
            "block_hash": head["hash"],
            "buffered_gas": buffered,
            "base_fee_per_gas_wei": str(fee_budget.quantity(head["baseFeePerGas"])),
            "priority_fee_per_gas_wei": str(tip),
            "eth_usd": str(eth_price),
            "l1_fee_upper_bound_wei": str(oracle("getL1FeeUpperBound(uint256)", size)),
            "budget_operator_fee_wei": str(oracle("getOperatorFee(uint256)", buffered)),
            "operator_balance_wei": str(balance),
            "remaining_budget_wei": str(fee_budget.TOTAL_BUDGET_WEI),
        }
        cap = dispatch.cap(quote, fee_budget.quantity(head["baseFeePerGas"]))
        return quote, D(cap.wei) * eth_price * D("1.02") / 10**18

    def open_claim_preview(self, value, head):
        """Optional read only for a second OPEN without a concurrent service vote."""
        from queue import Empty, Queue
        from threading import Thread

        deadline = time.monotonic() + PREVIEW_SECONDS
        results = Queue(maxsize=1)
        # A stuck DNS lookup may outlive this vote. Isolate the read session;
        # the worker cannot submit orders, log a decision or publish late data.
        reader = ServiceProvider(self.manager, self.operator, rpc=self.transport, clock=self.clock)
        reader._preview_deadline = deadline
        snapshot, block = deepcopy(value), deepcopy(head)

        def read():
            try:
                results.put_nowait(reader._preview(snapshot, block))
            except (RuntimeError, StopIteration, AttributeError, requests.RequestException):
                results.put_nowait(snapshot)
            finally:
                reader.close()

        try:
            Thread(target=read, daemon=True).start()
            result = results.get(timeout=max(0, deadline - time.monotonic()))
            return result if time.monotonic() < deadline else value
        except (Empty, RuntimeError, OSError):
            return value

    def _preview(self, value, head):
        from service_execution import add_claim_risk

        try:
            row, = value["_prior_positions"]
            priced, = value["positions"]
            if (value["block_hash"] != head["hash"] or value["status"] != "complete"
                    or value["block"] != int(head["number"], 16)
                    or row["salt"] != priced["salt"] or row["pool_id"] != priced["pool_id"]
                    or value.get("fees", {}).get("usd") is not None):
                return value
            pin = {"blockHash": head["hash"], "requireCanonical": True}
            if (fee_budget.quantity(self._rpc("eth_chainId", [])) != 8453
                    or _code_hash(self._rpc("eth_getCode", [MULTICALL, pin])) != MULTICALL_CODE_HASH):
                return value
            before = self._balances(self.manager, pin)
            if any(before[valuation.TOKENS[s]] != int(a["free_raw"]) for s, a in value["assets"].items()):
                return value
            call = data("claimFees(bytes32)", int(row["salt"], 16))
            sim, gas = self._simulate(head, call, row, [row])
            self._canonical(head)
            rec._unchanged_positions([row], sim["positions"])
            pair = (row["currency0"], row["currency1"])
            delta = tuple(sim["balances"][a] - before[a] for a in pair)
            if (not 0 < gas <= GAS_LIMIT or min(delta) < 0
                    or any(sim["balances"][a] != before[a] for a in set(ASSETS) - set(pair))
                    or not 0 <= self.clock() - int(head["timestamp"], 16) <= 120):
                return value
            preview = deepcopy(value)
            add_claim_risk(preview, row, delta)
            if "claim_risk_usd" not in preview:
                return value
            stable = delta[pair.index(valuation.TOKENS["USDC"])]
            preview["claim_sim_usd"] = str(D(preview["claim_risk_usd"]) + D(stable) * D(value["assets"]["USDC"]["price_usd"]) / 10**6)
            return preview
        except (ValueError, KeyError, TypeError, ArithmeticError, IndexError, OSError):
            return value

    def _balances(self, manager, pin):
        balances = {
            oc.ZERO: fee_budget.quantity(self._rpc("eth_getBalance", [manager, pin]))
        }
        for asset in ASSETS[1:]:
            balances[asset] = oc.words(
                self._rpc(
                    "eth_call",
                    [
                        {
                            "to": asset,
                            "data": data("balanceOf(address)", int(manager, 16)),
                        },
                        pin,
                    ],
                ),
                1,
            )[0]
        native = oc.words(
            self._rpc(
                "eth_call",
                [
                    {
                        "to": MULTICALL,
                        "data": data("getEthBalance(address)", int(manager, 16)),
                    },
                    pin,
                ],
            ),
            1,
        )[0]
        require(native == balances[oc.ZERO], "SERVICE_HELPER_BALANCE_MISMATCH")
        return balances

    def _simulate(self, head, calldata, row, prior=None):
        def view(target, signature, *args):
            return {
                "from": self.operator,
                "to": target,
                "data": data(signature, *args),
                "gas": hex(GAS_LIMIT),
                "value": "0x0",
            }

        import capped_recenter

        import topup

        capped = capped_recenter.is_call(calldata)
        topping = topup.is_call(calldata)
        prior = prior or [row]
        if capped:
            # Full burn removes the source before the one leg is reopened.
            prior = [p for p in prior if p["salt"] != row["salt"]] + [row]
        calls = [
            {
                "from": self.operator,
                "to": self.manager,
                "data": calldata,
                "gas": hex(GAS_LIMIT),
                "value": "0x0",
            },
            view(self.manager, "openPositionCount()"),
            view(self.manager, "openSalts(uint256)", 0),
            view(self.manager, "positionOf(bytes32)", int(row["salt"], 16)),
            view(MULTICALL, "getEthBalance(address)", int(self.manager, 16)),
            *[view(a, "balanceOf(address)", int(self.manager, 16)) for a in ASSETS[1:]],
        ]
        prior = prior or [row]
        for i, sibling in enumerate(prior):
            if i:
                calls.append(view(self.manager, "openSalts(uint256)", i))
            if sibling["salt"] != row["salt"]:
                calls.append(
                    view(self.manager, "positionOf(bytes32)", int(sibling["salt"], 16))
                )
        swap_call = capped or topping
        if swap_call:
            calls.append({"from": self.operator, "to": depth.MANAGER,
                "data": depth.state_data(row), "gas": hex(GAS_LIMIT), "value": "0x0"})
        result = self._rpc(
            "eth_simulateV1",
            [
                {
                    "blockStateCalls": [
                        {
                            "calls": calls,
                            "blockOverrides": {
                                "time": hex(int(head["timestamp"], 16) + 1),
                            },
                        }
                    ],
                    "validation": False,
                    "traceTransfers": False,
                    "returnFullTransactions": False,
                },
                {"blockHash": head["hash"], "requireCanonical": True},
            ],
        )
        require(
            isinstance(result, list)
            and len(result) == 1
            and isinstance(result[0], dict),
            "SERVICE_SIMULATION_INCOMPLETE",
        )
        block = result[0]
        require(
            block.get("parentHash") == head["hash"]
            and fee_budget.quantity(block["number"]) == int(head["number"], 16) + 1
            and fee_budget.quantity(block["timestamp"])
            == int(head["timestamp"], 16) + 1,
            "SERVICE_SIMULATION_PIN_INVALID",
        )
        outcomes = block["calls"]
        require(
            isinstance(outcomes, list)
            and len(outcomes) == len(calls)
            and all(
                isinstance(c, dict)
                and c.get("status") == "0x1"
                and "error" not in c
                and fee_budget.quantity(c["gasUsed"]) > 0
                for c in outcomes
            ),
            "SERVICE_SIMULATION_FAILED",
        )
        require(
            oc.words(outcomes[1]["returnData"], 1) == [len(prior)]
            and oc.words(outcomes[2]["returnData"], 1) == [int(prior[0]["salt"], 16)],
            "SERVICE_SIMULATED_INVENTORY_CHANGED",
        )
        position = inventory.decode_position(outcomes[3]["returnData"])
        position = {
            "salt": row["salt"],
            **position,
            **inventory.assess_position(position, row["current_tick"]),
        }
        balances = {
            a: oc.words(outcomes[i + 4]["returnData"], 1)[0]
            for i, a in enumerate(ASSETS)
        }
        positions = [position]
        index = 8
        for i, sibling in enumerate(prior):
            if i:
                require(
                    oc.words(outcomes[index]["returnData"], 1)
                    == [int(sibling["salt"], 16)],
                    "SERVICE_SIMULATED_INVENTORY_CHANGED",
                )
                index += 1
            if sibling["salt"] != row["salt"]:
                item = inventory.decode_position(outcomes[index]["returnData"])
                item = {
                    "salt": sibling["salt"],
                    **item,
                    **inventory.assess_position(item, sibling["current_tick"]),
                }
                rec._unchanged_positions([sibling], [item])
                positions.append(item)
                index += 1
        if topping:
            keyed = {p['salt']:p for p in positions}
            positions = [keyed[p['salt']] for p in prior]
        return {
            "source": "pinned_stateful_simulation",
            "success": True,
            "manager": self.manager,
            "operator": self.operator,
            "block_hash": head["hash"],
            "calldata": calldata,
            "positions": positions,
            "balances": balances,
            "simulated_block": block["number"],
            "simulated_timestamp": block["timestamp"],
            **({"open_salts": [p["salt"] for p in prior]} if capped or topping else {}),
            **({"logs": deepcopy(outcomes[0]["logs"]),
                "pool_poststate": depth.decode_state(outcomes[-1]["returnData"], row["fee"])} if swap_call else {}),
        }, fee_budget.quantity(outcomes[0]["gasUsed"])

    def _economics(self, read, manager, head, row, value, total, band=None):
        pool = next(
            p
            for p in read._pools(manager, entry._pin(head))
            if p["pool_id"] == row["pool_id"]
        )
        symbols = tuple(pool["pair"].split("/"))
        require(
            symbols in (("ETH", "USDC"), ("USDC", "cbBTC")), "SERVICE_POOL_UNSUPPORTED"
        )
        heads = read._history(head)
        states = [read._state(pool, h) for h in heads]
        portfolio.liquidity_history(states)
        state = states[-1]
        priced = next(r for r in value["positions"] if r["salt"] == row["salt"])
        require(
            state["tick"] == row["current_tick"]
            and int(state["sqrt_price_x96"]) == int(priced["sqrt_price_x96"]),
            "SERVICE_POOL_STATE_MISMATCH",
        )
        # Executable two-way quotes at ten times the maximum permitted LP size;
        # never substitute TVL/active liquidity for depth. Reject excessive impact.
        notional = entry.POLICY.max_position_usd / entry.POLICY.max_depth_fraction
        for direction, symbol in zip((True, False), symbols):
            amount = depth.amount_for_notional(
                notional,
                Fraction(value["assets"][symbol]["price_usd"]),
                decision.DECIMALS[symbol],
            )
            read._quote(
                pool, state, direction, amount, entry._pin(head), depth_probe=True
            )
        model = decision.Pool(
            row["pool_id"],
            *symbols,
            head["hash"],
            state["tick"],
            int(state["sqrt_price_x96"]),
            row["tick_spacing"],
            tuple(s["tick"] for s in states),
            True,
            True,
            False,
            notional,
            D(0),
            total,
            observed_at=tuple(int(h["timestamp"], 16) for h in heads),
        )
        rate, evidence = self._forecast(
            read,
            pool,
            heads,
            states,
            band or decision._band(model, entry.POLICY),
            row,
            value,
        )
        return [replace(model, fee_yield_per_day=rate)], evidence

    def _forecast(self, read, pool, heads, states, band, row, value):
        evidence = {
            "source": "pinned_in_range_fee_growth",
            "range": band,
            "samples": [],
            "reference_liquidity": int(row["liquidity"]),
            "pool_id": pool["pool_id"],
            "block_hash": heads[-1]["hash"],
        }
        try:
            require(
                band is not None
                and all(band[0] <= s["tick"] < band[1] for s in states),
                "SERVICE_FORECAST_NO_COMPARABLE_RANGE",
            )
            evidence_band, continuity = forecast_ranges.select(
                self._rpc, pool, heads, band
            )
            evidence.update(
                evidence_range=evidence_band,
                continuity=continuity,
                estimate_kind="historical_contained_range_lower_estimate",
            )
            charges = []
            for h, s in zip(heads, states):
                growth = forecast_ranges.inside(
                    self._rpc, pool, h, evidence_band, s["tick"]
                )
                charge = read._view(self.manager, "PROTOCOL_FEE_BPS()", entry._pin(h))[
                    0
                ]
                require(0 <= charge <= 10000, "SERVICE_FORECAST_CHARGE_INVALID")
                charges.append(charge)
                self._canonical(h)
                evidence["samples"].append(
                    {
                        "block_hash": h["hash"],
                        "block": int(h["number"], 16),
                        "timestamp": int(h["timestamp"], 16),
                        "tick": s["tick"],
                        "fee_growth_inside_x128": growth,
                    }
                )
            # Same range, liquidity and current usable oracle marks throughout.
            # Smallest interval net rate, maximum charge, worst capital denominator.
            # Deduct observed absolute inventory-value movement as a risk charge;
            # also dilute for the largest additional LP allowed by the existing cap.
            liquidity = int(row["liquidity"])
            dollars = [
                D(value["assets"][s]["price_usd"]) / 10 ** decision.DECIMALS[s]
                for s in pool["pair"].split("/")
            ]
            capital = [
                sum(
                    D(n) * p
                    for n, p in zip(
                        valuation.principal_amounts(
                            liquidity, *band, int(s["sqrt_price_x96"])
                        ),
                        dollars,
                    )
                )
                for s in states
            ]
            require(min(capital) > 0, "SERVICE_FORECAST_ZERO_CAPITAL")
            added = entry.POLICY.max_position_usd * liquidity / min(capital)
            rates = []
            evidence["intervals"] = []
            for i, (a, b) in enumerate(
                zip(evidence["samples"], evidence["samples"][1:])
            ):
                delta = [
                    y - x
                    for x, y in zip(
                        a["fee_growth_inside_x128"], b["fee_growth_inside_x128"]
                    )
                ]
                require(all(n >= 0 for n in delta), "SERVICE_FORECAST_GROWTH_REGRESSED")
                gross = [n * liquidity // 2**128 for n in delta]
                net = [n - (n * max(charges) + 9999) // 10000 for n in gross]
                income = sum(D(n) * p for n, p in zip(net, dollars))
                active = min(int(states[j]["active_liquidity"]) for j in (i, i + 1))
                net_risk = income * active / (active + added) - abs(
                    capital[i + 1] - capital[i]
                )
                evidence["intervals"].append(
                    {
                        "gross_raw_lower": gross,
                        "net_raw_lower": net,
                        "income_usd_lower": income,
                        "inventory_risk_charge_usd": abs(capital[i + 1] - capital[i]),
                        "dilution_factor": active / (active + added),
                        "risk_adjusted_income_usd": max(D(0), net_risk),
                    }
                )
                rates.append(
                    max(D(0), net_risk)
                    / max(capital)
                    * 86400
                    / (b["timestamp"] - a["timestamp"])
                )
            rate = min(rates)
            evidence.update(
                fee_yield_per_day=rate,
                protocol_fee_bps=max(charges),
                risk_charge="observed_absolute_inventory_value_change",
                reason_codes=[] if rate > 0 else ["SERVICE_FORECAST_NO_NET_GROWTH"],
            )
            return rate, evidence
        except (
            ValueError,
            KeyError,
            TypeError,
            ArithmeticError,
            OSError,
            StopIteration,
            requests.RequestException,
        ) as exc:
            reason = str(exc)
            if not re.fullmatch(r"SERVICE_FORECAST_[A-Z_]+", reason):
                reason = "SERVICE_FORECAST_UNAVAILABLE"
            evidence.update(fee_yield_per_day=D(0), reason_codes=[reason])
            return D(0), evidence

    @staticmethod
    def _loss(old, new, before, after, value, retained):
        priced = next(r for r in value["positions"] if r["salt"] == old["salt"])
        sqrt = int(priced["sqrt_price_x96"])
        pair = (old["currency0"], old["currency1"])
        symbols = tuple(
            next(s for s, a in valuation.TOKENS.items() if a == asset) for asset in pair
        )
        released = valuation.principal_amounts(
            int(old["liquidity"]), old["tick_lower"], old["tick_upper"], sqrt
        )
        minted = valuation.principal_amounts(
            int(new["liquidity"]), new["tick_lower"], new["tick_upper"], sqrt
        )
        require(
            all(before[a] == after[a] for a in set(ASSETS) - set(pair)),
            "SERVICE_UNRELATED_ASSET_CHANGED",
        )
        return sum(
            max(D(0), D(released[i] + before[a] + retained[a] - minted[i] - after[a]))
            * D(value["assets"][s]["price_usd"])
            / 10 ** decision.DECIMALS[s]
            for i, (a, s) in enumerate(zip(pair, symbols))
        )
