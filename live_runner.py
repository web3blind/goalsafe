"""One invocation per timer tick. Never create a journal on ordinary startup."""

import os
import sqlite3
import stat
import sys
from contextlib import ExitStack, closing
from hashlib import sha256
from pathlib import Path

import controller
import limits
import oracle_check as oc

ROOT = Path(__file__).resolve().parent
KEYS = Path.home() / ".goalsafe-community-keys"
DB = Path.home() / ".goalsafe-community-state" / "orders.sqlite"


def private(st, directory=False):
    if (
        st.st_uid != os.getuid()
        or st.st_mode != (stat.S_IFDIR | 0o700 if directory else stat.S_IFREG | 0o600)
        or (not directory and st.st_nlink != 1)
    ):
        raise ValueError("unsafe local state")


# Deployment-specific authorization is intentionally absent from the source release.
# Set these in a reviewed private build only. A CLI argument cannot override them.
MANAGER_SHA256 = None
OPERATOR_SHA256 = None
AI_START = None
AI_END = None


def require_deployment():
    if not (type(AI_START) is int and type(AI_END) is int and 0 < AI_START < AI_END <= AI_START + 30 * 86400
            and all(isinstance(pin, str) and len(pin) == 64 for pin in (MANAGER_SHA256, OPERATOR_SHA256))):
        raise ValueError('unconfigured deployment')


def identities():
    data = (ROOT / ".env.manager").read_bytes()
    cfg = (ROOT / ".env.operator-address").read_bytes()
    if (
        sha256(data).hexdigest()
        != MANAGER_SHA256
        or sha256(cfg).hexdigest()
        != OPERATOR_SHA256
        or cfg != (ROOT / "operator/.env.operator-address").read_bytes()
    ):
        raise ValueError("identity drift")
    settings = dict(s.split("=", 1) for s in cfg.decode().splitlines() if s)
    op = oc.address(settings["GOALSAFE_OPERATOR_ADDRESS"])
    if settings["GOALSAFE_CHAIN_ID"] != "8453":
        raise ValueError("chain mismatch")
    return oc.address(data.decode().strip()), op


def check_material(op):
    private(KEYS.lstat(), True)
    for name in ("operator.pem", "unlock", "public.bin"):
        private((KEYS / name).lstat())
    pub = (KEYS / "public.bin").read_bytes()
    if len(pub) != 65 or pub[0] != 4 or op.lower() != "0x" + oc.digest(pub[1:])[-40:]:
        raise ValueError("operator mismatch")


def initialize(db):
    db.parent.mkdir(mode=0o700)
    private(db.parent.lstat(), True)
    limits.initialize(db)
    check_db(db)


def check_db(db):
    private(db.parent.lstat(), True)
    private(db.lstat())
    with closing(limits.connect(db)) as conn:
        if conn.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ValueError("journal")
        conn.execute("select digest,nonce,paid from orders limit 1")


def topup_policy(candidate, mandate, manager, operator):
    """One shared adapter seam; never derive a permit from model-only fields."""
    from copy import deepcopy
    import bounded_topup
    import topup

    if (candidate.get('action')!='TOPUP' or mandate.get('action')!='TOPUP'
            or mandate.get('manager')!=manager or mandate.get('operator')!=operator
            or mandate.get('calldata')!=candidate.get('calldata')):
        raise ValueError('topup signing authority mismatch')
    plan=topup.decode(candidate,{'positions':mandate['prior_positions'],
        'block':candidate['block'],'block_hash':candidate['block_hash']},manager,operator)
    if (plan.leg!=mandate['approved_leg'] or list(plan.words)!=mandate['expected_service']['topup_words']
            or candidate['allocation']!=mandate['allocation']
            or candidate['expected_postconditions']!=mandate['allocation_display']
            or candidate['economics']!=mandate['topup_economics']):
        raise ValueError('topup signing candidate changed')
    c=deepcopy(candidate);m=deepcopy(mandate);m.pop('topup_policy',None)
    original=deepcopy((c,m))
    result=bounded_topup.policy(c,m,manager,operator)
    if not isinstance(result,dict) or not result or (c,m)!=original:
        raise ValueError('topup signer adapter mutated authority')
    return deepcopy(result)


def lazy_signer(folder, manager, operator):
    used = False

    def sign(tx, **policy):
        nonlocal used
        controller.signer.validate_signing_policy(tx, **policy)
        if (
            used
            or policy.get("expected_sender") != operator
            or policy.get("manager") != manager
            or policy.get("operation") not in {"allocate", "claimFees", "recenter", "moveLiquidity"}
        ):
            raise ValueError("signing denied")
        used = True
        private(folder.lstat(), True)
        with ExitStack() as stack:
            fds = []
            for name in ("operator.pem", "unlock"):
                fd = os.open(
                    folder / name,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                )
                stack.callback(os.close, fd)
                private(os.fstat(fd))
                fds.append(fd)
            return controller.verified_signer(*fds)(tx, **policy)

    return sign


def prepare_advise(prompt):
    """Secret-free admission, also invoked before the durable API-attempt quota."""
    import time

    from ai_client import wire_request

    system, wire = wire_request(prompt)
    if AI_START is not None and not AI_START <= time.time() < AI_END - 10:
        raise ValueError("AI budget window")
    return system, wire


def advise(prompt):
    import time

    from ai_client import DeepSeek

    require_deployment()
    system, prompt = prepare_advise(prompt)
    with os.fdopen(
        os.open(KEYS / "advisor.env", os.O_RDONLY | os.O_NOFOLLOW)
    ) as src:
        private(os.fstat(src.fileno()))
        (key,) = [
            line.partition("=")[2].strip().strip(chr(39) + chr(34))
            for line in src
            if line.partition("=")[0].strip() == "DEEPSEEK_API_KEY"
        ]
    result = DeepSeek(key)(prompt, system=system)
    if time.time() >= AI_END:
        raise ValueError("AI expired")
    return result


advise.prepare = prepare_advise


def main(args):
    stage = ["startup"]
    try:
        return _main(args, stage)
    except Exception as error:
        # Fixed categories only: never stringify exceptions or their attributes.
        category = next((name for kind, name in (
            (sqlite3.Error, "journal"),
            (OSError, "io"),
            (ValueError, "validation"),
            (TypeError, "type"),
        ) if isinstance(error, kind)), "unexpected")
        print(f"GoalSafe: operator needs review stage={stage[0]} category={category}", file=sys.stderr)
        raise


def _main(args, stage):
    os.umask(0o077)
    if args not in (["--check"], ["--initialize"], ["--execute"]):
        return 2
    stage[0] = "deployment"
    require_deployment()
    stop = DB.parent / "STOP"
    if args == ["--execute"]:
        stage[0] = "stop_create"
        private(DB.parent.lstat(), True)
        stop.mkdir(mode=0o700)
        fd = os.open(DB.parent, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    stage[0] = "identity"
    manager, operator = identities()
    if args != ["--execute"]:
        stage[0] = "key_material"
        check_material(operator)
    if args == ["--check"]:
        print("public identity and file modes verified")
        return 0
    if args == ["--initialize"]:
        stage[0] = "initialize_network"
        from preflight import PublicRPC

        with closing(PublicRPC()) as rpc:
            if int(rpc("eth_chainId", []), 16) != 8453 or any(
                int(rpc("eth_getTransactionCount", [operator, tag]), 16) != 0
                for tag in ("latest", "pending")
            ):
                raise ValueError("history")
        stage[0] = "initialize_journal"
        initialize(DB)
        return 0
    stage[0] = "journal_check"
    check_db(DB)
    stage[0] = "cycle_setup"
    import time

    from live_cycle import run_cycle
    from operator_notes import record
    from service_provider import ServiceProvider

    started = int(time.time())
    stage[0] = "cycle"
    with closing(ServiceProvider(manager, operator, snapshot_cache=True)) as service_evidence:
        result = run_cycle(
            DB,
            manager,
            operator,
            sign=lazy_signer(KEYS, manager, operator),
            service_evidence=service_evidence,
            advisor=advise,
        )
    stage[0] = "result_validation"
    status = result["status"]
    if status not in (
        "HOLD",
        "PENDING",
        "SETTLED",
        "REVIEW",
        "BUSY",
        "REVERTED",
    ):
        raise ValueError("unknown result")
    if status != "BUSY":
        stage[0] = "note_write"
        with closing(sqlite3.connect(DB.as_uri() + "?mode=rw", uri=True)) as journal:
            record(
                journal, started, result, getattr(service_evidence, "reason_codes", ())
            )
    stage[0] = "output"
    print(status)
    if status in {"REVIEW", "REVERTED"}:
        return 1
    # PENDING has a durable intent; controller permits reconciliation only.
    stage[0] = "stop_clear"
    stop.rmdir()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception:  # noqa: BLE001 - prevent exception payloads entering the journal
        raise SystemExit(1) from None
