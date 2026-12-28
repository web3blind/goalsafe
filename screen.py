"""One event review per snapshot. Only paper candidates, never permissions."""

import json
from pathlib import Path

from events import ingest_review


def screen(snapshot, text, now=None):
    review = ingest_review(snapshot, text, now=now)
    candidates = []
    if review["accepted"] and review["action"] in ("NO_ALERT", "STOP"):
        pools = json.loads(Path("data/depth.json").read_text())["pools"]
        for p in pools:
            if not set(p["pair"].split("/")).intersection(review["blocked_assets"]):
                candidates.append(p["pool_id"])
    return {
        "event_review": review,
        "candidates": candidates,
        "execution_authorized": False,
    }


if __name__ == "__main__":
    import sys

    print(
        json.dumps(
            screen(
                json.loads(Path(sys.argv[1]).read_text()), Path(sys.argv[2]).read_text()
            ),
            ensure_ascii=False,
        )
    )
