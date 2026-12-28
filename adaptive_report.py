import json
from pathlib import Path
from statistics import mean

from adaptive import card, evaluate
from basket import history


def main():
    data = json.loads(Path("data/votes.json").read_text())
    rows = history()
    windows = [rows[i : i + 57] for i in (0, 56, 112, 168, 225)]
    if len(rows) != 282 or [card(w) for w in windows] != json.loads(
        data["prompt"].split("Rows: ")[1].removesuffix(".")
    ):
        raise ValueError("input mismatch")
    print("GoalSafe. Один пакет из пяти решений модели", data["model"])
    print(
        "Виртуальный пересмотр на 13-м снимке. ETH/cbBTC 0,05%, 10% корзины. Модель может только отклонить вход. Последнее окно — декабрь."
    )
    print(
        "Условно: обмен 0,1% оборота, газ 0,01% капитала за вход, AI 0,001% за решение. Комиссии приблизительные, без выхода и создания менеджера. Реальный счёт AI неизвестен."
    )
    diffs = []
    for i, (w, v, why) in enumerate(
        zip(windows, data["votes"], data["reasons"], strict=True), 1
    ):
        print(f"\nОкно {i}.", v["action"], why)
        results = []
        for mode, label in zip(
            ("hold", "dynamic", "rules", "ai"),
            ("Хранение", "Пересмотр весов без LP", "Правила с LP", "С участием AI"),
            strict=True,
        ):
            a = evaluate(w, mode, v)
            results.append(a["ret"])
            print(
                f"{label}: {a['ret']:.4%}, просадка {a['dd']:.4%}, комиссии LP {a['fees']:.4%}."
            )
        h, d, r, m = results
        diffs.append((d - h, r - d, m - r, m - d, m - h))
    for label, subset in [
        ("Первые четыре в среднем", diffs[:4]),
        ("Декабрь", diffs[4:]),
    ]:
        print("\n" + label + ", процентных пунктов:")
        for name, x in zip(
            (
                "Пересмотр против хранения",
                "LP по правилам против пересмотра",
                "AI против правил",
                "AI против пересмотра без LP",
                "AI против хранения",
            ),
            zip(*subset, strict=True),
            strict=True,
        ):
            print(f"{name}: {100 * mean(x):+.5f}")


if __name__ == "__main__":
    main()
