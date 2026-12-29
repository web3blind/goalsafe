"""Воспроизводимый offline-разбор через ai_choice.choose и ai_client.DeepSeek.

Только синтетические данные и SQLite :memory:. HTTP-транспорт заменён локальной
фикстурой; выбор не передаётся исполнителю. Не импортирует runtime-тесты.
"""

import argparse
import json
import sqlite3
from unittest.mock import patch

import ai_choice
import ai_client

NONCE = "00000000000000000000000000000001"
NOW = 1800000000


def reply(choice, reason):
    """Точный протокол ответа; фиксированный nonce разрешён только в демо."""
    return json.dumps({"nonce": NONCE, "choice": choice, "reason": reason},
                      separators=(",", ":"))


def fixture(*, topup=False):
    """Две синтетические CLAIM-позиции, не реальные проверенные мандаты."""
    candidates, mandates, positions, pools = [], [], [], []
    for i, pair in enumerate(("ETH/USDC", "USDC/cbBTC")):
        pool, salt = f"demo-pool-{i}", f"demo-position-{i}"
        positions.append({"pool_id": pool, "salt": salt, "tick_lower": -100, "tick_upper": 100})
        pools.append({"pool_id": pool, "pair": pair, "depth_usd": "1000000",
                      "fee": 500, "tick": 0, "observed_ticks": [-2, 1, 0],
                      "observed_at": [NOW - 120, NOW - 60, NOW]})
        candidates.append({"action": "CLAIM", "expected_postconditions": {"salt": salt}})
        mandates.append({"action": "CLAIM", "complete": True, "critical": False,
                         "checked_at": NOW, "expires_at": NOW + 60,
                         "claim_min_usd": ("0.03", "0.06")[i],
                         "total_cost_upper_usd": "0.01", "reserve_usdc": "10"})
    value = {"principal_usd": "100", "lp_principal_usd": "30", "positions": positions,
             "assets": {"ETH": {"free_usd": "20", "lp_principal_usd": "10", "price_usd": "2000"},
                        "USDC": {"free_usd": "40", "lp_principal_usd": "10", "price_usd": "1"},
                        "cbBTC": {"free_usd": "10", "lp_principal_usd": "10", "price_usd": "50000"}},
             "fees": {"usd": None}}
    if topup:
        # Synthetic incremental allocation only; no incumbent carry/earned yield.
        candidates = [{
            "action": "TOPUP",
            "expected_postconditions": {
                "salt": "demo-position-0", "tick_lower": -100, "tick_upper": 100,
                "max_usdc_debit_raw": "10000000", "swap_amount_in": "5000000",
                "min_amount_out": "2000000000000000", "min_free_usdc_raw": "10000000",
            },
            "economics": {"incremental_forecast_usd": "0.03", "cost_upper_usd": "0.01",
                          "incumbent_carry_counted_usd": "0", "forecast_not_earnings": True},
            "allocation": {"target_usd": "25", "old_principal_usd": "15",
                           "sibling_principal_usd": "15"},
        }]
        mandates = [dict(mandates[0], action="TOPUP")]
    return candidates, value, mandates, pools


class OfflineClient(ai_client.DeepSeek):
    """Настоящие сборка HTTP-body и разбор envelope, но без HTTP-вызова."""

    def __init__(self, raw):
        super().__init__("synthetic-not-a-credential")
        self.raw = raw
        self.request = None
        self.transport_calls = 0

    def _request(self, body):
        self.transport_calls += 1
        self.request = json.loads(body)
        return json.dumps({"model": self.MODEL, "choices": [
            {"finish_reason": "stop", "message": {"content": self.raw}}
        ]}).encode("utf-8")


class OfflineAdvisor:
    def __init__(self, raw):
        self.client = OfflineClient(raw)

    def prepare(self, prompt):
        return ai_client.wire_request(prompt)

    def __call__(self, prompt):
        system, wire = self.prepare(prompt)
        return self.client(wire, system=system)


def run_reply(raw, *, topup=False):
    """Возвращает только безопасные результаты, не сырой невалидный ответ."""
    candidates, value, mandates, pools = fixture(topup=topup)
    advisor = OfflineAdvisor(raw)
    db = sqlite3.connect(":memory:")
    try:
        # Детерминизм фикстуры, НЕ пример генерации nonce для боевого режима.
        with patch.object(ai_choice.secrets, "token_hex", return_value=NONCE):
            selected = ai_choice.choose(db, candidates, value, mandates, advisor,
                                        lambda: NOW, pools=pools)
        row = db.execute("SELECT choice,reason,allowed,features FROM ai_decisions ORDER BY id DESC LIMIT 1").fetchone()
        if row is None:
            raise RuntimeError("synthetic demo did not reach parser")
        choice, reason, allowed, text = row
        features = json.loads(text)
        failure = features.get("failure_stage")
        index = features.get("selected_index")
        if selected is not None and selected is not candidates[index]:
            raise RuntimeError("original candidate identity lost")
        request = advisor.client.request
        if request is None:
            raise RuntimeError("synthetic transport not reached")
        wire_bytes = sum(len(m["content"].encode("utf-8")) for m in request["messages"])
        return {"status": "INVALID_HOLD" if failure else "HOLD" if selected is None else "SELECTED_NOT_EXECUTED",
                "choice": choice, "reason": reason, "index": index, "allowed": bool(allowed),
                "failure_stage": failure, "signed": False, "network_requests": 0,
                "transport_calls": advisor.client.transport_calls, "wire_bytes": wire_bytes,
                "request": request}
    finally:
        db.close()


def print_result(result):
    for name in ("status", "choice", "reason", "index", "allowed", "failure_stage", "wire_bytes"):
        print(f"{name}: {result[name]}")
    print("Подписи: нет. Сетевые запросы: 0. Исполнение: отсутствует.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Синтетическое демо ИИ без сети, ключей и подписи.")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("demo", help="Четыре сценария последовательно (по умолчанию).")
    sub.add_parser("prompt", help="Точные system/user, HTTP-параметры и пример ответа.")
    parse = sub.add_parser("parse", help="Разобрать JSON-строку через настоящий choose/парсер.")
    parse.add_argument("--reply", required=True, help="Ответ с фиксированным демонстрационным nonce.")
    for command in (sub.choices["prompt"], parse):
        command.add_argument("--topup", action="store_true", help="Синтетическое меню с одним TOPUP.")
    args = parser.parse_args(argv)
    if args.command == "parse":
        result = run_reply(args.reply, topup=args.topup)
        print_result(result)
        return 2 if result["failure_stage"] else 0
    if args.command == "prompt":
        raw = reply("TOPUP" if args.topup else "B", "ECONOMICS_OK")
        result = run_reply(raw, topup=args.topup)
        print("Синтетический HTTP-body; он никуда не отправлен:")
        print(json.dumps(result["request"], ensure_ascii=False, indent=2))
        print("Точный демонстрационный ответ (не результат обращения к модели):")
        print(raw)
        print(f"system+user UTF-8 bytes: {result['wire_bytes']} / {ai_client.WIRE_BUDGET}")
        return 0
    scenarios = (("1. Модельный HOLD (синтетический ответ)", reply("HOLD", "ECONOMICS_BAD")),
                 ("2. Выбор второго варианта (синтетический ответ)", reply("B", "ECONOMICS_OK")),
                 ("3. Невалидный ответ: отказ правил", '{"choice":"CLAIM"}'))
    for label, raw in scenarios:
        print(label)
        print_result(run_reply(raw))
        print()
    print("4. TOPUP: синтетическое пополнение существующей позиции")
    print_result(run_reply(reply("TOPUP", "ECONOMICS_OK"), topup=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())