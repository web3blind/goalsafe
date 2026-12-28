from statistics import mean

from basket import history, trial


def main():
    r = history()
    if len(r) != 282:
        raise ValueError("incomplete")
    print(
        "GoalSafe Index. Base. Историческая модель без сделок. В начале каждого периода ETH 40%, cbBTC 40%, USDC 20%. Это не параметры реального счёта."
    )
    print(
        "Три пула: ETH/USDC 0,3%, ETH/cbBTC и USDC/cbBTC по 0,05%. В каждый внесено 10% всей корзины. Остальное на балансе. Границы от центрального тика плюс и минус 1200 тиков. Вариант одного пула размещает 30% только в ETH/cbBTC."
    )
    print(
        "Покупка исходной корзины, создание, газ, AI и выход не включены. В календарном варианте одно восстановление долей в середине, условные расходы 0,1% от оборота в одну сторону. Это внешний ориентир, не действие оператора. Комиссии LP приближены по глобальным счётчикам между снимками внутри диапазона за вычетом 10%. USDC принят за доллар. Пересечения между снимками неизвестны."
    )
    results = []
    for i, label in zip(
        (0, 56, 112, 168, 225),
        (
            "6–20 октября",
            "20 октября – 3 ноября",
            "3–17 ноября",
            "17 ноября – 1 декабря",
            "1–16 декабря",
        ),
        strict=True,
    ):
        w = r[i : i + 57]
        print("\n" + label + " 2026 года.")
        modes = [
            ("Хранение", "hold", set()),
            ("Календарь", "calendar", set()),
            ("Три пула", "static", set()),
            ("Только ETH/cbBTC", "static", {2}),
        ]
        scores = []
        for name, mode, skip in modes:
            a = trial(w, mode, skip, share=0.30 if skip else 0.10)
            scores.append(a)
            print(
                f"{name}: {100 * a['ret']:+.3f}%. Просадка {100 * a['dd']:.2f}%. Максимальное отклонение веса {100 * a['drift']:.2f} процентного пункта. Оценка комиссий {100 * a['fee']:.3f}% начальной стоимости."
            )
        results.append(scores)
        guard = trial(w, "guard")
        print(
            f"Проверка до входа: наибольшая доля ETH или cbBTC в стресс-сценариях {100 * guard['stress']:.2f}%. Допущено пулов: {guard['count']}."
        )
    print(
        "\nПервые четыре периода. Декабрь отдельно. Средняя разница с хранением, в процентных пунктах. Не годовая доходность."
    )
    for j, name in enumerate(("Календарь", "Три пула", "Только ETH/cbBTC"), 1):
        ds = [s[j]["ret"] - s[0]["ret"] for s in results[:4]]
        print(
            f"{name}: {100 * mean(ds):+.3f}. Выше хранения в {sum(d > 0 for d in ds)} из 4. Без дохода от комиссий: {100 * mean(d - s[j]['fee'] for d, s in zip(ds, results[:4], strict=True)):+.3f}."
        )


if __name__ == "__main__":
    main()
