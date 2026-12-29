# Промпты и offline-выбор ИИ

## Быстрый запуск

Запускайте из корня **плоского** комплекта: `ai_demo.py` рядом с актуальными
`ai_choice.py`, `ai_client.py` и остальными runtime-модулями. Нужен Python с
зависимостями проекта, включая `requests` и `pycryptodome`. Демо ничего не
устанавливает и не скачивает. Не подставляйте рабочие ключи, адреса или БД.

```sh
mkdir -p .demo-home
HOME="$PWD/.demo-home" PYTHONDONTWRITEBYTECODE=1 python ai_demo.py
HOME="$PWD/.demo-home" PYTHONDONTWRITEBYTECODE=1 python ai_demo.py prompt
HOME="$PWD/.demo-home" PYTHONDONTWRITEBYTECODE=1 python ai_demo.py prompt --topup
HOME="$PWD/.demo-home" PYTHONDONTWRITEBYTECODE=1 python -m unittest -v test_ai_demo
```

Демо последовательно показывает корректный HOLD, выбор второго CLAIM,
невалидный ответ и выбор TOPUP. Вывод линейный, без таблиц, цвета и меню.
`prompt` печатает полный HTTP-body, включая точные system/user и параметры
клиента, **но не отправляет его**. `--topup` переключает `prompt` и `parse`
на отдельную фикстуру с одним TOPUP.

```sh
HOME="$PWD/.demo-home" PYTHONDONTWRITEBYTECODE=1 python ai_demo.py parse --reply '{"nonce":"00000000000000000000000000000001","choice":"HOLD","reason":"RISK_UNKNOWN"}'
HOME="$PWD/.demo-home" PYTHONDONTWRITEBYTECODE=1 python ai_demo.py parse --topup --reply '{"nonce":"00000000000000000000000000000001","choice":"TOPUP","reason":"ECONOMICS_OK"}'
```

Ответ передаётся строкой, не путём к файлу. Код `parse`: `0` — корректный
выбор или HOLD; `2` — ответ отвергнут. Невалидный ответ не печатается обратно.

## Что настоящее, что синтетическое

Путь: синтетические кандидаты → настоящий `ai_choice.choose` → настоящий
`ai_client.wire_request` → настоящий `DeepSeek.__call__` → локальный
`OfflineClient._request` → настоящий разбор envelope и ответа → привязка
к исходному объекту → SQLite **`:memory:`**. Заменены только HTTP-транспорт
и генератор nonce. Runtime-тесты проекта не импортируются. Для каждого
сценария создаётся новая пустая БД в памяти; история не сохраняется.

Это проверка протокола, **не вызов модели** и не доказательство качества
решений. `deepseek-flash` в синтетическом envelope лишь проходит проверку
клиента. Сетевых запросов, подписей, транзакций и платных вызовов **0**.
`allowed=True` означает только внутреннее принятие предложения выборщиком,
не полномочие на исполнение. У демо нет пути передачи предложения подписанту.

## Новый ответ: только nonce, choice, reason

Ровно три ключа. `index` больше не передаётся моделью — даже `index:null`
является лишним полем и отвергается. Действие и исходный индекс определяются
локально вместе по точному токену из `menu`:

- В меню из двух CLAIM: `menu="AB"`, `A` → исходный индекс 0, `B` → индекс 1.
  Просто `CLAIM`, число, строка `"1"` или выдуманный токен недопустимы.
- В меню из одного TOPUP: `menu=["TOPUP"]`; ответ — `TOPUP`, не `A` и не `TOPUP0`.
- `HOLD` допустим независимо от меню; локальный индекс результата — `None`.

Корректный HOLD при неизвестном риске:

```json
{"nonce":"00000000000000000000000000000001","choice":"HOLD","reason":"RISK_UNKNOWN"}
```

Синтетический выбор второго CLAIM:

```json
{"nonce":"00000000000000000000000000000001","choice":"B","reason":"ECONOMICS_OK"}
```

Результат: `SELECTED_NOT_EXECUTED`, локально `choice=CLAIM`, `index=1`.
Возвращается именно исходный объект, без создания или увеличения действия.
`ECONOMICS_OK` — код мнения, не независимое доказательство выгоды.

Причины действия: `RISK_OK`, `ECONOMICS_OK`, `MARKET_CALM`. Причины HOLD:
`RISK_HIGH`, `RISK_UNKNOWN`, `ECONOMICS_BAD`, `MARKET_UNSTABLE`,
`MANDATE_STALE`, `MANDATE_INCOMPLETE`, `ERROR`. Причина должна соответствовать
выбранному исходу.

Пример невалидного ответа: `{"choice":"CLAIM"}`. Результат:
`INVALID_HOLD`, `choice=HOLD`, `reason=ERROR`, `failure_stage=schema`,
`allowed=False`. Это отказ парсера, не решение модели ждать. При корректном
HOLD `failure_stage=None`. Дубликаты ключей, неверный nonce, лишний index,
неизвестные причины и токены отвергаются. Сбой envelope провайдера отдельно
отмечается `provider_model`/`provider_envelope`, а не выдаётся за модельный HOLD.
Фиксированные nonce и время допустимы только в демо; в рабочем пути nonce
случайный одноразовый, контекст и мандаты должны оставаться свежими.

## Синтетические суммы и TOPUP GoalSafe

Два CLAIM относятся к ETH/USDC и USDC/cbBTC. Нижние пределы сбора —
`0.03 USD` и `0.06 USD`, верхний предел затрат каждого — `0.01 USD`.

Отдельный TOPUP — пополнение существующей ETH/USDC-позиции, не OPEN:
максимальный валовой дебет `10 USDC`, из него swap `5 USDC` с синтетическим
минимумом выхода `2000000000000000` raw ETH; резерв `10 USDC`.
Целевая аллокация `25 USD`, старый principal `15 USD`, соседняя позиция
`15 USD`; runtime передаёт caps `[40,50] USD`. `newUSDC=0` в схеме означает
отсутствие нового OPEN-principal, **не бесплатный TOPUP**: расход отдельно
передан как `grossUSDCmax`.

Сравниваются только **добавочный прогноз** `0.03 USD` и верхняя стоимость
`0.01 USD`. Carry старой позиции явно `0`, `forecast_not_earnings=True`.
Прогноз не является заработанными комиссиями. Фикстура не подтверждает
реальные предварительные проверки, мандаты, риск, лимиты или источники.
Это admission-summary, не полный датированный mainnet-контекст.
Неизвестный риск не становится безопасным от валидного JSON: безопасный
смысловой исход при существенной неопределённости — HOLD.

## Точные wire-примеры

Следующие system/user получены настоящим кодировщиком для этих фикстур.
Английские инструкции оставлены дословно. Текущие значения всегда показывает
`prompt`; wire может использовать колонки `O` или факторизацию `S`/`G`.
Токены `menu` выравниваются с переданными строками, не с придуманными индексами.

### Два CLAIM

**system**

```text
Net risk/cost>HOLD;2LP room.JSON only;exact keys nonce,choice,reason;copy nonce.choice="HOLD"|menu[row];menu aligns rows;copy exact token.reason:act=RISK_OK,ECONOMICS_OK,MARKET_CALM;HOLD=RISK_{HIGH,UNKNOWN},ECONOMICS_BAD,MARKET_UNSTABLE,MANDATE_{STALE,INCOMPLETE},ERROR.O/D:scalar|[row]|{v,i}=v[i[row]].P $ETH/USDC/cbBTC;D[t,choice,reason,pair,ok]!=fills;X[t,ok,wei].post=free bounds;dt/ds:tLast|tick/at;dLo/Hi+tick.OPEN=gas;yield forecast;null unknown.
```

**user**

```json
{"nonce":"00000000000000000000000000000001","N":2,"menu":"AB","O":{"action":"CLAIM","pair":["ETH/USDC","USDC/cbBTC"],"depth$":1000000,"ppm":500,"tick":0,"dLo":-100,"dHi":100,"ETH$":2000,"costMax$":"0.01000000","claimMin$":["0.03000000","0.06000000"],"newUSDC":0,"reserveUSDC":10,"dt":[[-2,1,0],[-2,1,0]],"at":1800000000,"ds":[[-120,-60,0],[-120,-60,0]]},"P":{"free":[20,40,10],"n":2,"NAV":100,"fees":null,"weights":[0.3,0.5,0.2]},"D":[],"X":null}
```

System+user: **899 UTF-8 байт** при лимите **1600**, не число токенов.

### Один TOPUP

**system**

```text
JSON only;exact keys nonce,choice,reason;copy nonce;choice="HOLD"|menu[row];menu aligns rows;copy exact token.act:{RISK,ECONOMICS}_OK|MARKET_CALM;HOLD:RISK_{HIGH,UNKNOWN}|ECONOMICS_BAD|MARKET_UNSTABLE|MANDATE_{STALE,INCOMPLETE}|ERROR.S all;G:CSV/hex/rows.Net risk/cost>HOLD;2LP room;null=?;issuer/bounds!=OK.E/U/B=ETH/USDC/cbBTC;post=freeBounds;dLo/Hi+tick;dt/ds+tick/at.yield~.
```

**user**

```json
{"nonce":"00000000000000000000000000000001","N":1,"menu":["TOPUP"],"P":{"free":[20,40,10],"n":2,"NAV":100,"fees":null,"weights":[0.3,0.5,0.2]},"D":[],"X":null,"S":{"action":"TOPUP","pair":"ETH/USDC","depth$":1000000,"ppm":500,"tick":0,"dLo":-100,"dHi":100,"E$":2000,"costMax$":"0.01000000","newU":0,"swapU":5,"swapMinRaw":2000000000000000,"resU":10,"dt":[-2,1,0],"at":1800000000,"ds":[-120,-60,0],"addForecast$":"0.03000000","grossUSDCmax":10,"target$":25,"old$":15,"sibling$":15,"caps$":[40,50]},"G":[]}
```

System+user: **882 UTF-8 байт** при лимите **1600**, не число токенов.

Скаляр колонки общий для строк, массив индексируется по строке;
`{v,i}` означает `v[i[row]]`. В факторизации `S` — общие поля, `G` — группы
различающихся значений; компактную схему поясняет соответствующий system.
`dLo/dHi` — границы относительно текущего tick, `dt/ds` — история tick/времени.
`P` содержит портфель в порядке ETH/USDC/cbBTC. `D=[]` — новая демо-БД без
решений; `X=null` — результаты исполнения неизвестны доступной схеме,
**не ноль исполнений**. `fees=null` — неизвестно, не нулевая комиссия.

HTTP-параметры клиента: `temperature=0`, `max_tokens=180`, `stream=false`,
`response_format={"type":"json_object"}`, `thinking={"type":"disabled"}`.
Это параметры клиента, не настройки агента, выполняющего демонстрацию.

## Правила и экономика запросов

Модель сравнивает предоставленные варианты с HOLD, но в демо её мнение
задано фикстурой. Правила допускают кандидатов, проверяют nonce, точный токен,
причину, свежесть, неизменность и квоты. После выбора нужны отдельные мандаты,
лимиты и проверки исполнения.

Runtime допускает не более **1 попытки в час**, **4 в сутки**, дедупликация
контекста — **6 часов**. Начатые неудачные попытки тоже учитываются; локальный
отказ до вызова не является платным запросом. Новая БД на каждый сценарий
служит независимости примеров, **не образец обхода квот**.

Экономия — события и допуск до обращения, ограниченное меню и wire-бюджет,
не бесконечные повторы ради нужного ответа. Реальная цена зависит от тарифа,
токенов и числа попыток, не только байтов. Газ, проскальзывание и протокольные
комиссии учитываются отдельно; доходность и окупаемость ИИ не обещаются.
