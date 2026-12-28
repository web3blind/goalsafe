from statistics import mean

from active import simulate
from basket import history, source


def main():
    rows = history()
    ts = [x["ts"] for x in source()]
    if len(rows) != 282:
        raise ValueError("archive")
    print(
        "GoalSafe. Base. Историческая модель, без транзакций. Пять отдельных окон с перезапуском. Последнее — декабрь."
    )
    print(
        "Корзина ETH/cbBTC/USDC 40/40/20. В LP по 10%: ETH/USDC 0,3%, ETH/cbBTC и USDC/cbBTC 0,05%. ±1200 тиков от округлённого вниз центра."
    )
    print(
        "Рабочая доля — средняя доля всей корзины в диапазоне, по состоянию в начале каждого интервала с учётом его длительности. Покрытие — время с хотя бы одной такой позицией по этой оценке."
    )
    print(
        "Два снимка подряд вне диапазона, не чаще раза в сутки для пары. До 6 перестановок, оборот до 35%, затраты до 0,3% исходной суммы. Стресс-лимит криптоактива 51% для перестановки."
    )
    print(
        "Газ условно 0,01% за вход или перенос, обмен по оценке корзины с комиссией пула и проскальзыванием 0,05%. Затраты с отдельного баланса. Комиссии по глобальным счётчикам с вычетом 10%, не точные выплаты. USDC принят за доллар. Нет проверки исторического оракула, цены исполнения, создания, выхода и AI. Это правила без новостей."
    )
    groups = []
    for i in [0, 56, 112, 168, 225]:
        groups.append(
            [
                simulate(rows[i : i + 57], ts[i : i + 57], mode)
                for mode in ("hold", "static", "active")
            ]
        )
    for label, subset in [
        ("Первые четыре в среднем", groups[:4]),
        ("Декабрь", groups[4:]),
    ]:
        print("\n" + label)
        for name, group in zip(
            ("Хранение", "Статический LP", "Активный LP"),
            zip(*subset, strict=True),
            strict=True,
        ):
            print(name)
            for k, title in [
                ("ret", "Результат"),
                ("working", "Рабочая доля"),
                ("coverage", "Покрытие"),
                ("fees", "Комиссии LP"),
                ("cost", "Затраты"),
                ("dd", "Просадка"),
            ]:
                print(f"{title}: {mean(g[k] for g in group):.3%}")
            print("Всего перестановок:", sum(g["moves"] for g in group))
        print(
            "Активный против статического, п.п.:",
            round(100 * mean(a["ret"] - s["ret"] for _, s, a in subset), 4),
        )
    for n, (_, s, a) in enumerate(groups, 1):
        print(
            f"Окно {n}: разница {(a['ret'] - s['ret']) * 100:+.4f} п.п., переносов {a['moves']}, оборот {a['turn']:.3%}."
        )


if __name__ == "__main__":
    main()
