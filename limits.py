"""One Base operator journal. No RPC, signature or permission to broadcast.
Caller must confirm canonical receipts, post-state, identity, and complete fee.
"""

import os
import re
import sqlite3
from contextlib import closing

GAS = 10**15
CAPITAL = 50_000_000
CENT = 10**24  # wei times ETH/USD quoted in hundred-millionths


def initialize(path):
    """Dedicated operator only: initial nonce 0, no outside sends.

    Never recreate a journal to match an existing account. Check latest and
    pending nonce against the full journal before signing; reconcile any gap.
    """
    os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with closing(sqlite3.connect(path)) as db:
        db.execute(
            "CREATE TABLE orders (digest TEXT PRIMARY KEY, nonce INTEGER UNIQUE, created INTEGER, ceiling INTEGER, price INTEGER, principal INTEGER, confirmed INTEGER, paid INTEGER, success INTEGER) STRICT"
        )


def connect(path):
    return sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True)


def reserve(path, now, *, digest, nonce, wei, price_e8, principal):
    if (
        not re.fullmatch("[a-f0-9]{64}", digest)
        or any(
            type(x) is not int or x < 0 for x in (now, nonce, wei, price_e8, principal)
        )
        or not wei
        or not price_e8
        or wei * price_e8 > CENT
    ):
        raise ValueError("invalid reservation or fee")
    with closing(connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        gas, used, last, seq = db.execute(
            "SELECT coalesce(sum(paid),0),coalesce(sum(principal),0),max(confirmed),count(*) FROM orders"
        ).fetchone()
        if db.execute(
            "SELECT 1 FROM orders WHERE confirmed IS NULL OR success!=1 OR paid>ceiling OR digest=?",
            (digest,),
        ).fetchone():
            raise ValueError("stop: unresolved, failed or duplicate")
        if nonce != seq:
            raise ValueError("nonce mismatch: reconcile dedicated operator history")
        if last is not None and now - last < 3600:
            raise ValueError("cooldown")
        if used + principal > CAPITAL or gas + wei > GAS:
            raise ValueError("budget")
        db.execute(
            "INSERT INTO orders VALUES(?,?,?,?,?,?,NULL,NULL,NULL)",
            (digest, nonce, now, wei, price_e8, principal),
        )


def settle(path, digest, confirmed, paid, success):
    if (
        type(confirmed) is not int
        or type(paid) is not int
        or paid <= 0
        or type(success) is not bool
    ):
        raise ValueError("invalid receipt")
    with closing(connect(path)) as db, db:
        if (
            db.execute(
                "UPDATE orders SET confirmed=?, paid=?, success=? WHERE digest=? AND confirmed IS NULL AND created<=?",
                (confirmed, paid, success, digest, confirmed),
            ).rowcount
            != 1
        ):
            raise ValueError("no matching intent")
