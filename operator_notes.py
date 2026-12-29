"""Bounded evidence and local explanations. No news text reaches the trading model."""

import json
import re
import sqlite3
from contextlib import closing
from datetime import timedelta
from pathlib import Path

import events


def topics(rows, now):
    signals = set()
    for r in rows:
        age = now - events.timestamp(r["updated_at"])
        if age.total_seconds() < 0:
            raise ValueError("future")
        if age >= events.CRITICAL_WINDOW:
            continue
        body = (r["title"] + " " + r.get("text", "")).lower()
        # Only an unambiguous closure AND explicit absence of mainnet impact.
        # Check the whole notice; never clear another row or a RiskGate veto.
        if re.fullmatch(
            r"(?:ethereum )?security advisory(?: (?:is|has been))? (?:resolved|closed)"
            r"[;:,. –—-]+(?:no (?:ethereum )?mainnet impact|no impact on (?:ethereum )?mainnet|"
            r"(?:ethereum )?mainnet (?:was |is )?unaffected)\.?",
            " ".join(body.split()),
        ):
            signals.add("publication")
            continue
        if re.search(
            r"vulnerab|exploit|security alert|network outage|finality issue|security advisory|emergency",
            body,
        ):
            signals.add("security")
        elif re.search(r"upgrade|hard fork|mainnet|client release", body):
            signals.add("upgrade")
        else:
            signals.add("publication")
    return next(
        (x for x in ("security", "upgrade", "publication") if x in signals), "quiet"
    )


def bulletin():
    source = next(s for s in events.SOURCES if s["id"] == "ethereum")
    body = events.fetch_public(source["url"])
    now = events.utcnow()
    rows, stamp = events.rss_events(source, body, now.isoformat())
    events.check_provider_times(rows, stamp, now.isoformat())
    if not rows or now - events.timestamp(stamp) > timedelta(days=14):
        raise ValueError("stale")
    return topics(rows, now)


WHY = {
    "capped_validation_failed": "Независимая проверка ограниченного переноса не пройдена. Подпись и отправка не выполнялись; это отказ программы, не HOLD ИИ.",
    "capped_signer_unsupported": "Подписант не поддерживает ограниченный перенос. Подпись и отправка не выполнялись; это отказ программы, не HOLD ИИ.",
    "capital_return_price_unverified": "Нужна проверка учёта возвращённого капитала: цена снятия не подтверждена. Непроверенная сумма не зачислена; повтор операции не разрешён. Это не HOLD ИИ.",
    "capital_review": "Нужна проверка учёта возвращённого капитала: цена снятия не подтверждена. Непроверенная сумма не зачислена; повтор операции не разрешён. Это не HOLD ИИ.",
    "SERVICE_EXISTING_STRESS_CAP": (
        "Исторический отказ по отменённому ограничению 60%. "
        "Текущий мандат: до $40 на пару и $50 общего капитала; "
        "эта старая запись не устанавливает текущий отказ."
    ),
    "topup_signer_unsupported": "Пополнение не подписывали: проверка ограниченной политики подписанта не пройдена.",
    "topup_settlement_unavailable": "Пополнение не подписывали: не подтверждён отдельный учёт старых комиссий при исполнении.",
    "service_no_candidates": "Нет подходящих вариантов обслуживания позиций. ИИ не запрашивали.",
    "service_rejected": "Ни один вариант обслуживания не прошёл обязательные проверки. ИИ не запрашивали.",
    "service_evidence_unavailable": "Для проверки операций не хватило актуальных данных.",
    "SERVICE_RECENTER_CARRY_UNPROVEN": "Доход от комиссий в новом диапазоне не подтверждён.",
    "SERVICE_FORECAST_NO_NET_GROWTH": "В проверенном интервале нет подтверждённого прироста чистых комиссий.",
    "SERVICE_FORECAST_NO_COMPARABLE_RANGE": "Не найден сопоставимый диапазон для расчёта комиссий.",
    "SERVICE_FORECAST_BOUNDARY_UNINITIALIZED": "На границах диапазона не хватает истории комиссий.",
    "SERVICE_ALL_IN_COST_EXCEEDED": "Расходы превышают лимит.",
    "admission_failed": "Программа остановилась до отправки операции. Точная причина неизвестна.",
    "SERVICE_RPC_UNAVAILABLE": "Не удалось получить ответ от узла Base.",
    "SERVICE_RPC_HTTP_FAILURE": "Узел Base вернул ошибку связи.",
    "SERVICE_RPC_INVALID_RESPONSE": "Узел Base вернул неполные или неверные данные.",
    "SERVICE_RPC_REJECTED_READ": "Узел Base отклонил запрос данных.",
    "SERVICE_EVIDENCE_STALE": "Данные для операции устарели.",
    "SERVICE_SIMULATION_FAILED": "Пробный расчёт операции в Base завершился ошибкой.",
    "SERVICE_SIMULATION_INCOMPLETE": "Узел Base не вернул полный результат пробного расчёта.",
    "SERVICE_PIN_CHANGED": "Блок Base изменился во время проверки.",
    "action_cooldown": "Ещё не истёк интервал между проверками операции.",
    "service_not_due": "По действующим условиям нет подходящей операции.",
    "entry_not_open": "Условия открытия позиции не выполнены.",
    "ai_hold": "Нет действующего согласия ИИ.",
    "ai_window_expired": "Запрос ИИ не отправлен: срок допуска истёк или оставшегося окна недостаточно для ответа. Лимит обращений не списан.",
    "ai_sources_stale": "Запрос ИИ не отправлен: источники устарели или устареют до окончания ответа. Лимит обращений не списан.",
    "ai_clock_invalid": "Запрос ИИ не отправлен: не удалось подтвердить последовательность времени. Лимит обращений не списан.",
    "ai_local_refusal": "Запрос не отправлен: превышен размер контекста или истёк срок разрешения. Лимит обращений не списан.",
    "fee_budget_exceeded": "Исчерпан бюджет сетевых комиссий.",
    "no_swap_recenter_infeasible": "Перенос без обмена при этом составе активов не подходит.",
    "news_security": "В публикации Ethereum есть сигнал риска. Действие заблокировано.",
    "news_missing": "Свежесть публикаций Ethereum не подтверждена.",
    "risk_stop": "Проверка внешних рисков не пройдена.",
}
CHECKS = {
    "claim_floor": "Программа остановила сбор комиссий: расчёт показал сумму ниже допустимого минимума.",
    "state_changed": "При повторном расчёте остатки или позиция вышли за согласованные пределы.",
    "cost_changed": "При повторной проверке выросла предельная стоимость операции.",
    "expired": "Не удалось подтвердить полноту и свежесть данных к моменту операции.",
    "evidence": "Не удалось подтвердить данные о позиции и пуле для выбранного блока Base.",
    "cost_limit": "Расходы не укладываются в лимит операции или общий бюджет сетевых комиссий.",
    "head": "Не удалось подтвердить актуальность последнего блока Base.",
    "reorg": "Во время проверки изменился блок Base. Нужен новый расчёт.",
    "nonce": "Номера транзакций в сети и журнале не совпали.",
    "claim_cost": "Сумма к сбору не превысила требуемый порог относительно расходов.",
    "capital": "Превышен лимит вложений.",
    "risk": "Управление остановлено по правилу риска портфеля.",
    "io": "Не удалось прочитать или передать данные при подготовке операции.",
    "journal": "Ошибка доступа к журналу операций.",
}
STATUS = {
    "HOLD": "Действие не выполнено.",
    "REVIEW": "Нужна проверка оператора.",
    "REVERTED": "Транзакция отклонена сетью.",
    "PENDING": "Результат операции ещё не подтверждён.",
    "SETTLED": "Исполнение подтверждено.",
    "BUSY": "Другой цикл ещё работает.",
}
ACTIONS = {
    "OPEN": "открытие позиции",
    "CLAIM": "сбор комиссий",
    "RECENTER": "перенос диапазона",
}


FAILURES = {
    "interrupted": "Нет записи о завершении попытки.",
    "json": "Ответ не прошёл разбор JSON.",
    "schema": "Неверная структура ответа.",
    "nonce": "Не совпал идентификатор запроса.",
    "reason": "Недопустимое действие или обоснование.",
    "index": "Неверный номер варианта.",
    "age": "Ответ не прошёл проверку времени.",
    "mandate": "Допуск операции больше не действителен.",
    "mutation": "Варианты изменились до принятия ответа.",
    "timeout": "Истекло время ожидания.",
    "provider_http_auth": "Провайдер отклонил авторизацию или доступ.",
    "provider_http_quota": "Провайдер потребовал оплату.",
    "provider_http_rate": "Провайдер ограничил частоту запросов.",
    "provider_http_request": "Провайдер отклонил запрос.",
    "provider_http_server": "Ошибка сервера провайдера.",
    "provider_http_other": "Неожиданный статус HTTP.",
    "provider_model": "Не удалось подтвердить модель.",
    "provider_finish": "Генерация не завершилась штатно.",
    "provider_envelope": "Неверная структура ответа провайдера.",
    "provider_oversize": "Ответ провайдера превышает лимит.",
    "provider_transport": "Ошибка соединения с провайдером.",
}


def record(db, started, result, codes):
    status = result["status"]
    reason = result.get("reason")
    if status == "HOLD" and reason not in {
        "ai_local_refusal",
        "ai_window_expired",
        "ai_sources_stale",
        "ai_clock_invalid",
        "news_security",
        "news_missing",
        "capped_validation_failed",
        "capped_signer_unsupported",
        "capital_return_price_unverified",
        "capital_review",
    }:
        reason = next((x for x in reversed(codes) if x in WHY), reason)
    msg = STATUS[status]
    if (
        status == "HOLD"
        and reason == "service_not_due"
        and result.get("service_observation", {}).get("decision", {}).get("reason")
        == "observation_read_failed"
    ):
        failure = result["service_observation"]["decision"].get("read_failure")
        why = {
            "safe_stale": "безопасный блок Base старше 120 секунд",
            "safe_future": "метка времени блока Base из будущего",
            "checkpoint_age": "блок Base не прошёл проверку времени",
            "rpc_unavailable": "нет ответа от узлов Base",
            "snapshot_invalid": "не удалось подтвердить снимок Base",
        }.get(failure if isinstance(failure, str) else None, "причина не установлена")
        msg += f" Не удалось прочитать данные для торгового цикла: {why}. Мониторинг позиций выполняется отдельно."
    elif reason == "admission_failed":
        msg += " " + CHECKS.get(result.get("check_failed"), WHY[reason])
    elif reason in WHY:
        msg += " " + WHY[reason]
    import topup

    explanations = {
        'topup_position_off_reference': 'действующий диапазон отклонён oracle (PositionOffReference); диапазон не меняли',
        'topup_oracle_check_unavailable': 'не удалось проверить oracle для действующего диапазона',
        'topup_oracle_rejected': 'oracle не разрешил действующий диапазон',
        'topup_confirmed_capital_required': 'нет подтверждённого свободного капитала USDC',
        'topup_documented_usdc_exhausted': 'превышен подтверждённый остаток USDC',
        'topup_incremental_forecast_unknown': 'нет подтверждённого прогноза для прироста ликвидности',
        'topup_no_incremental_benefit': 'выгода прироста не покрывает полную стоимость',
        'topup_position_or_portfolio_cap': 'превышается действующий лимит позиции или портфеля',
        'topup_settlement_fee_schema_unverified': 'не подтверждена схема событий для отдельного учёта старых комиссий',
        'topup_outside_existing_range': 'цена вне действующего диапазона',
        'topup_action_cooldown': 'ещё действует интервал между операциями',
        'topup_portfolio_risk_veto': 'проверка риска не разрешила пополнение',
        'topup_option_evidence_unavailable': 'не хватает проверяемых данных для этого варианта',
    }
    for item in topup.public_diagnostics(result.get('topup_diagnostics', [])):
        msg += f" Пополнение {item['pair']} не допущено: {explanations[item['reason']]}."
    ai_id = None
    with db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS operator_notes(id INTEGER PRIMARY KEY, created INTEGER NOT NULL, message TEXT NOT NULL, ai_id INTEGER UNIQUE) STRICT"
        )
        if db.execute("PRAGMA table_info(ai_decisions)").fetchone():
            row = db.execute(
                "SELECT id,features,choice,reason,allowed FROM ai_decisions WHERE created>=? ORDER BY id DESC LIMIT 1",
                (started,),
            ).fetchone()
            if (
                row
                and not db.execute(
                    "SELECT 1 FROM operator_notes WHERE ai_id=?", (row[0],)
                ).fetchone()
            ):
                from ai_choice import RU

                ai_id, features, choice, why, allowed = row
                f = json.loads(features)
                if "options" in f or "failure_stage" in f:
                    options = f.get("options", [f])
                    index = f.get("selected_index")
                    failed = "failure_stage" in f or "selected_index" not in f
                    if not allowed and (failed or len(options) > 1 or why == "ERROR"):
                        if failed:
                            stage = f.get("failure_stage")
                            detail = FAILURES.get(
                                stage if isinstance(stage, str) else None,
                                "Точная причина не записана.",
                            )
                            decision = f"Нет подтверждённого решения ИИ. {detail}"
                        else:
                            detail = "Код ответа ERROR." if why == "ERROR" else RU[why]
                            decision = f"ИИ выбрал ожидание. {detail}"
                        msg = f"Вариантов: {len(options)}. {decision} {msg}"
                        db.execute(
                            "INSERT INTO operator_notes(created,message,ai_id) VALUES(?,?,?)",
                            (started, msg, ai_id),
                        )
                        return
                    if allowed:
                        matches = [
                            o
                            for pos, o in enumerate(options)
                            if o.get("index", pos) == index
                        ]
                        if len(matches) != 1:
                            raise ValueError("invalid selection")
                        f = matches[0]
                    else:
                        f = options[0]
                pair = f["market"]["pair"]
                if pair not in ("ETH/USDC", "USDC/cbBTC"):
                    raise ValueError("pair")
                what = ACTIONS[f["action"]]
                verb = (
                    "предложил" if allowed and choice == f["action"] else "не одобрил"
                )
                detail = RU[why]
                if f["action"] == "CLAIM" and "claim_min_usd" in f["economics"]:
                    from decimal import Decimal

                    fees = Decimal(f["economics"]["claim_min_usd"])
                    cost = Decimal(f["economics"]["cost_upper_usd"])
                    detail += (
                        f" По оценке в центах: накоплено не менее {fees * 100:f}, "
                        f"расходы до {cost * 100:f}, останется не менее {(fees - cost) * 100:f}. "
                        "Сбор не меняет диапазон."
                    )
                msg = f"ИИ {verb} {what} для {pair}. " + detail + " " + msg
            elif reason == "ai_hold":
                from ai_choice import MAX_PER_DAY, _counts

                if _counts(db, started)[1] >= MAX_PER_DAY:
                    msg = "Действие не выполнено. Нового решения ИИ нет: исчерпан лимит обращений за последние 24 часа."
        db.execute(
            "INSERT INTO operator_notes(created,message,ai_id) VALUES(?,?,?)",
            (started, msg, ai_id),
        )


def report(db, cursor, now):
    latest = db.execute(
        "SELECT id,created,message FROM operator_notes ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not latest or not 0 <= now - latest[1] <= 2100:
        return {
            "cursor": cursor,
            "changed": True,
            "summary": "Данные оператора устарели. Исполнение не подтверждено.",
        }
    rows = db.execute(
        "SELECT id,message,ai_id FROM operator_notes WHERE id>? AND id<=? ORDER BY id DESC LIMIT 32",
        (cursor, latest[0]),
    ).fetchall()
    if not rows:
        return {"cursor": cursor, "changed": False, "summary": ""}
    last = db.execute(
        "SELECT message FROM operator_notes WHERE id=?", (cursor,)
    ).fetchone()
    noteworthy = [
        m
        for _, m, a in reversed(rows)
        if a
        or m.startswith(
            (STATUS["SETTLED"], STATUS["REVIEW"], STATUS["REVERTED"], STATUS["PENDING"])
        )
    ]
    detail = next((m for _, m, _ in rows if WHY["action_cooldown"] not in m), latest[2])
    if not noteworthy or noteworthy[-1] != detail:
        noteworthy.append(detail)
    return {
        "cursor": latest[0],
        "changed": bool(
            rows
            and (
                not last
                or last[0] != detail
                or any(a for _, _, a in rows)
                or len(noteworthy) > 1
            )
        ),
        "summary": " ".join(dict.fromkeys(noteworthy)),
    }


def read_notes(history):
    prev = {}
    cursor = 0
    try:
        if history.exists():
            with history.open("rb") as f:
                f.seek(max(0, f.seek(0, 2) - 262144))
                prev = json.loads(f.read().splitlines()[-1]).get("operator", {})
                cursor = int(prev.get("cursor", 0))
        path = Path.home() / ".goalsafe-community-state" / "orders.sqlite"
        with closing(
            sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
        ) as db:
            info = report(db, cursor, int(events.utcnow().timestamp()))
        if (
            history.exists()
            and prev.get("summary") == info["summary"]
            and "ИИ " not in info["summary"]
        ):
            info["changed"] = False
        return info
    except (OSError, ValueError, TypeError, IndexError, sqlite3.Error):
        return {
            "cursor": cursor,
            "changed": True,
            "summary": "Нет доступа к журналу оператора.",
        }
