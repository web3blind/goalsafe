from datetime import UTC, datetime

from market import Path, json, pid
from replay import load, simulate

rows = load("arbitrum")
base = load("aligned")
if len(rows) != 57 or [a for a, _ in rows] != [a for a, _ in base]:
    raise ValueError("incomplete")
print(
    "GoalSafe. Историческая модель, без сделок. Время UTC:",
    *[datetime.fromtimestamp(x[0], UTC).isoformat() for x in (rows[0], rows[-1])],
)
print(
    "57 снимков. USDC принят за доллар. Стоимость портфеля по средней цене двух пулов. Вход и выход по 3 цента на позицию, обмен по ставке пула плюс 0,05%. Выход в двух активах. Комиссии приближённые: 90% прироста глобального счётчика, если обе границы интервала во времени внутри диапазона. Пересечения между снимками неизвестны. Не учтены создание менеджера и AI."
)
print(
    "Два диапазона: 40% капитала около цены, 30% на снижении, 30% свободно. DCA70: 4 покупки на 70% капитала. Расходы вычтены из стоимости, не из остатков."
)
for n, r in [("base", base), ("arbitrum", rows)]:
    print("\nСеть", n)
    for f in [500, 3000]:
        d = json.loads(Path(f"data/{n}{f}.json").read_text())["data"]["attributes"]
        if d["address"] != pid(n, f):
            raise ValueError("pool")
        print(
            d["name"],
            "Снимок GeckoTerminal: резерв",
            round(float(d["reserve_in_usd"])),
            "USD. Объём за сутки",
            round(float(d["volume_usd"]["h24"])),
            "USD.",
        )
    for name, c in [
        ("Хранение USDC", "hold"),
        ("Покупка ETH сразу", "buy"),
        ("DCA70", "dca70"),
        ("DCA100", "dca"),
        ("Упрощённое накопление под ценой", "edge"),
        ("Оба диапазона 0,05%", "500"),
        ("Оба диапазона 0,3%", "3000"),
        ("Два пула", "adaptive"),
    ]:
        a = simulate(r, 100, c)
        print(
            f"{name}. Из 100 осталось {a['nav']:.2f}. ETH {a['eth']:.6f}. USDC {a['usdc']:.2f}. Просадка {100 * a['dd']:.2f}%. Расходы {a['cost']:.3f}."
        )
    for size in (10, 50, 100, 500, 1000):
        print(
            f"Старт {size}. Пул 0,3% минус DCA70: {simulate(r, size, '3000')['nav'] - simulate(r, size, 'dca70')['nav']:.3f} USD."
        )
    for c in ("3000", "adaptive"):
        diff = []
        for i in range(0, 41, 4):
            w = r[i : i + 17]
            diff.append(simulate(w, 100, c)["nav"] - simulate(w, 100, "dca70")["nav"])
        print(
            c,
            "выше DCA70 в",
            sum(v > 0 for v in diff),
            "из",
            len(diff),
            "перекрывающихся коротких окон.",
        )
    w = r[16:]
    a = simulate(w, 100, "adaptive")
    b = simulate(w, 100, "split")
    print(
        "Разбор выбранного эпизода с 17-го снимка. Изменений:",
        len(a["log"]),
        "Разница с бездействием к концу периода:",
        round(a["nav"] - b["nav"], 3),
        "USD.",
    )
