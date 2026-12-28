import json
from datetime import UTC, datetime
from pathlib import Path

from base_history import blocks, check
from ladder import equivalent, replay
from replay import load


def compare(rows, size=100):
    out = {}
    for mode in ("dca", "staged", "pace"):
        r = replay(rows, size, mode)
        r["zero"] = replay(rows, size, mode, scale=0)["nav"]
        out[mode] = r
    return out


def main():
    raw = Path("data/earlier.jsonl").read_text().splitlines()
    if len(raw) != len(blocks):
        raise ValueError("incomplete")
    for i, line in enumerate(raw):
        check(json.loads(line), i)
    earlier = load("earlier")
    cases = [earlier[i : i + 57] for i in range(0, 224, 56)] + [load("aligned")]
    print(
        "GoalSafe. Base, ETH/USDC. Историческая модель, не сделки. Каждый период начинается со 100 USDC. Четыре равных входа. Резерв 30 USDC. Оценка ETH по пулу 0,05%. В декабре даты неравномерны. Время округлено до минуты UTC."
    )
    print(
        "DCA — регулярные покупки. Центр — четыре позиции в пуле 0,3% около текущей цены. Сдвиг — те же позиции со смещением при падении или отставании в ETH. Доля UniSafe 10% комиссий. Газ 0,03 доллара за операцию, проскальзывание 0,05% плюс ставка пула при обмене. Издержки вычтены из стоимости отдельно от количеств токенов. Без стоимости создания менеджера и AI. Вариант без начислений обнуляет доход LP, не отменяет расходы. Оценка комиссий по глобальным счётчикам между снимками неточна. Без проверки оракула, точного маршрута обмена и исполнения."
    )
    scores = []
    for rows in cases:
        result = compare(rows)
        scores.append(result)
        print(
            "\nПериод:",
            *[
                datetime.fromtimestamp(round(t / 60) * 60, UTC).strftime("%d.%m %H:%M")
                for t in (rows[0][0], rows[-1][0])
            ],
        )
        for k, title in [("dca", "DCA"), ("staged", "Центр"), ("pace", "Сдвиг")]:
            r = result[k]
            print(
                f"{title}. Стоимость {r['nav']:.2f}. ETH {r['eth']:.6f}. USDC {r['usdc']:.2f}. Просадка {r['dd'] * 100:.2f}%. Затраты {r['cost']:.2f}. Без начислений {r['zero']:.2f}. Равный резерв, эквивалент ETH {equivalent(r, 30, rows[-1][1][0][0]):.6f}."
            )
    print("\nЧетыре периода до декабря, без реинвестирования между ними.")
    for k in ("staged", "pace"):
        for key in ("nav", "eth", "zero"):
            delta = [s[k][key] - s["dca"][key] for s in scores[:-1]]
            print(
                {"staged": "Центр", "pace": "Сдвиг"}[k],
                {"nav": "по стоимости", "eth": "по ETH", "zero": "без начислений"}[key],
                "лучше DCA в",
                sum(d > 0 for d in delta),
                "из 4. Средняя разница",
                round(sum(delta) / 4, 6),
            )
    print("Декабрь использовался при разработке. Это не независимая проверка.")
    return scores


if __name__ == "__main__":
    main()
