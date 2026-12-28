"""Scheduled observation only. No signing backend or model-controlled actions."""

import fcntl
import json
import os
from decimal import Decimal
from pathlib import Path

import events
import oracle_check as o
import shadow


def summary(r):
    if r["execution_authorized"] is not False:
        raise ValueError("not shadow")
    result: dict = {"USDC": str(Decimal(r["usdc_raw"]).scaleb(-6).normalize())}
    result["USDC"] = format(Decimal(result["USDC"]), "f")
    if "inventory" in r:
        snap = r["inventory"]
        result.update(
            block=snap["block"],
            positions=snap["open_position_count"],
            ranges=[p["range_status"] for p in snap["positions"]],
        )
    else:
        result.update(
            block=r["block"],
            positions=r["positions"],
            allocate_simulation=r["allocate"],
            narrow=sum(v is True for row in r["rows"] for v in row["checks"][:2]),
            central=sum(row["checks"][-1] is True for row in r["rows"]),
        )
    return result


def previous(history):
    try:
        with history.open("rb") as log:
            log.seek(max(0, log.seek(0, 2) - 262144))
            row = json.loads(log.read().splitlines()[-1])
    except (OSError, ValueError, IndexError):
        return None
    if not isinstance(row, dict) or "chain_failure" in row:
        return None
    n, ranges = row.get("positions"), row.get("ranges", [])
    if type(n) is not int or not isinstance(ranges, list) or len(ranges) != n:
        return None
    if any(v not in ("in_range", "below_range", "above_range") for v in ranges):
        return None
    return {"positions": n, "ranges": ranges}


def observe():
    data: dict = {"mode": "read_only", "utc": events.utcnow().isoformat()}
    try:
        cfg = Path(".env.operator-address").read_text()
        if cfg != Path("operator/.env.operator-address").read_text():
            raise ValueError("operator mismatch")
        settings = dict(x.split("=", 1) for x in cfg.splitlines())
        if settings["GOALSAFE_CHAIN_ID"] != "8453":
            raise ValueError("wrong chain")
        data.update(
            summary(
                shadow.simulate(
                    o.address(Path(".env.manager").read_text().strip()),
                    o.address(settings["GOALSAFE_OPERATOR_ADDRESS"]),
                )
            )
        )
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        ArithmeticError,
        RuntimeError,
    ) as err:
        data["chain_failure"] = type(err).__name__
    snapshot = events.collect()
    data["failed_sources"] = [s["id"] for s in snapshot["sources"] if not s["ok"]]
    data["complete"] = snapshot["coverage_complete"]
    data["events"] = [
        [
            r["source_id"],
            r["status"],
            r["title"][:140],
            str((r.get("updates") or [{}])[0].get("body", ""))[:260],
        ]
        for r in snapshot["events"][:30]
    ]
    data["omitted"] = len(snapshot["events"]) - len(data["events"])
    return data


if __name__ == "__main__":
    os.umask(0o077)
    folder = Path(".env.watch")
    with (folder / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = observe()
        history = folder / "history"
        from operator_notes import read_notes

        record["operator"] = read_notes(history)
        record["previous"] = previous(history)
        if history.exists() and history.stat().st_size > 8000000:
            history.replace(folder / "previous")
        with history.open("a") as log:
            print(json.dumps(record, ensure_ascii=False), file=log)
        print(json.dumps(record, ensure_ascii=False))
