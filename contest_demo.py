"""Read-only, offline contest comparison; never submits or invents AI votes."""

import argparse
import hashlib
import json
from datetime import UTC, datetime
from itertools import pairwise
from pathlib import Path
from statistics import mean

from active import accrue, simulate
from adaptive import card, evaluate
from basket import TARGET, history, inventory, prices, source, start, value, weights

OFFSETS = (0, 56, 112, 168, 225)
FILES = ('earlier.jsonl', 'aligned.jsonl', 'triangle.jsonl')
GAS = 0.0001
AI_COST = 0.00001


def validate_votes(archive, windows):
    """Bind existing replay to prefix-only cards; not provider authentication."""
    try:
        features = json.loads(archive['prompt'].split('Rows: ')[1].removesuffix('.'))
        votes = archive['votes']
        valid = (
            isinstance(archive['model'], str) and bool(archive['model'])
            and features == [card(w[:13]) for w in windows]
            and len(votes) == len(windows) == len(archive['reasons'])
            and all(type(v) is dict and v in ({'action': 'OPEN'}, {'action': 'HOLD'})
                    for v in votes)
            and all(isinstance(r, str) for r in archive['reasons'])
        )
    except (KeyError, TypeError, IndexError, AttributeError, ValueError) as exc:
        raise ValueError('invalid AI replay or history binding') from exc
    if not valid:
        raise ValueError('invalid AI replay or history binding')
    return votes


def adaptive_activity(rows, times, result):
    if not result['lp']:
        return 0.0, 0.0
    nav = value(start(rows[0], 'hold', set())[0], prices(rows[12]))
    _, legs = start(rows[12], 'static', {2}, share=0.1 * nav)
    earned = [0.0] * 3
    working = coverage = 0.0
    for n in range(12, len(rows) - 1):
        row = rows[n]
        if n > 12:
            accrue(rows[n - 1], row, legs, earned)
        px = prices(row)
        quotes = [s[0] for s in row]
        live = [leg for leg in legs if leg[1] <= quotes[leg[0]] < leg[2]]
        total = value(inventory(result['idle'], legs, quotes), px) + value(earned, px)
        dt = times[n + 1] - times[n]
        working += dt * value(inventory([0.0] * 3, live, quotes), px) / total
        coverage += dt * bool(live)
    duration = times[-1] - times[0]
    return working / duration, coverage / duration


def summarize(rows, raw, *, adaptive=False, activity=(0.0, 0.0), ai=False):
    if adaptive:
        tokens = raw['inventory']
        turnover = raw['turnover']
        opening = GAS * raw['lp']
        ai_expense = AI_COST if ai and raw['reason'] in ('open', 'veto', 'no valid vote') else 0
        expenses = {'swap': turnover * 0.001, 'gas': opening, 'ai': ai_expense}
        working, coverage = activity
        moves = 0
        fees = raw['fees']
    else:
        tokens = [x + y for x, y in zip(raw['principal'], raw['earned'], strict=True)]
        turnover = raw['turn']
        entries = 0 if raw['cost'] == 0 else 3
        expenses = {'gas': GAS * (entries + raw['moves']),
                    'swap': raw['cost'] - GAS * (entries + raw['moves']), 'ai': 0.0}
        working, coverage = raw['working'], raw['coverage']
        moves, fees = raw['moves'], raw['fees']
    hold = start(rows[0], 'hold', set())[0]
    return {
        'status': 'available', 'nav': 1 + raw['ret'], 'return': raw['ret'],
        'drawdown': raw['dd'], 'cost': raw['cost'], 'expenses': expenses,
        'fees_estimate': fees, 'fee_tokens_estimate': raw['earned'],
        'tokens_gross': tokens,
        'token_delta_vs_hold': [x - y for x, y in zip(tokens, hold, strict=True)],
        'final_weights_gross': weights(tokens, prices(rows[-1])),
        'working': working, 'coverage': coverage, 'moves': moves,
        'turnover': turnover,
    }


def build_report():
    rows = history()
    archive_rows = source()
    if len(rows) != 282 or len(archive_rows) != 282:
        raise ValueError('expected complete 282-row shared archive')
    times = [r['ts'] for r in archive_rows]
    windows = [rows[i:i + 57] for i in OFFSETS]
    vote_path = Path('data/votes.json')
    ai_archive = json.loads(vote_path.read_text()) if vote_path.exists() else None
    votes = validate_votes(ai_archive, windows) if ai_archive is not None else None
    files = (*FILES, 'votes.json') if votes is not None else FILES
    fingerprints = {f: hashlib.sha256(Path('data', f).read_bytes()).hexdigest() for f in files}
    output = []
    ai_deltas = []
    for number, (i, w) in enumerate(zip(OFFSETS, windows, strict=True)):
        ts = times[i:i + 57]
        if any(not 0 < b - a < 36000 for a, b in pairwise(ts)):
            raise ValueError('invalid window times')
        strategies = {
            name: summarize(w, simulate(w, ts, mode))
            for name, mode in [('hold', 'hold'), ('static_lp', 'static'),
                               ('active_lp', 'active')]
        }
        raw = evaluate(w, 'dynamic')
        strategies['reweight'] = summarize(w, raw, adaptive=True)
        if votes is None:
            strategies['ai'] = {'status': 'unavailable',
                                'reason': 'data/votes.json missing; no invented AI decisions'}
        else:
            raw = evaluate(w, 'ai', votes[number])
            strategies['ai'] = summarize(w, raw, adaptive=True,
                                         activity=adaptive_activity(w, ts, raw), ai=True)
            rules = evaluate(w, 'rules')
            ai_deltas.append(raw['ret'] - rules['ret'])
        output.append({'number': number + 1, 'samples': len(w),
                       'start_utc': datetime.fromtimestamp(ts[0], UTC).isoformat(),
                       'end_utc': datetime.fromtimestamp(ts[-1], UTC).isoformat(),
                       'strategies': strategies})
    comparisons = {}
    for mode in ('reweight', 'static_lp', 'active_lp', 'ai'):
        if mode == 'ai' and votes is None:
            comparisons[mode] = {'status': 'unavailable'}
            continue
        delta = [w['strategies'][mode]['return'] - w['strategies']['hold']['return']
                 for w in output]
        comparisons[mode] = {'mean_first_four_vs_hold': mean(delta[:4]),
                             'wins_first_four_vs_hold': sum(x > 0 for x in delta[:4]),
                             'december_vs_hold': delta[4]}
    if votes is not None:
        comparisons['ai']['mean_first_four_vs_matched_rules'] = mean(ai_deltas[:4])
        comparisons['ai']['december_vs_matched_rules'] = ai_deltas[4]
    return {
        'schema': 1, 'capital_unit_usdc': 1, 'target': TARGET,
        'archive_sha256': fingerprints,
        'ai_model': ai_archive['model'] if ai_archive else None,
        'windows': output, 'comparisons': comparisons,
        'limitations': ['not_independent', 'paper_only', 'approximate_global_fee_growth',
                        'costs_external_to_token_inventory', 'no_setup_or_exit_cost',
                        'no_historical_oracle_or_execution_proof',
                        'coverage_is_snapshot_proxy_not_actual_usefulness',
                        'ai_vs_active_is_not_ai_attribution',
                        'saved_ai_provider_provenance_not_authenticated'],
    }


def render(report):
    lines = [
        'GoalSafe: историческая модель, не доказательство превосходства или исполнения.',
        'Одна исходная корзина ETH/cbBTC/USDC 40/40/20; окна перезапускаются.',
        'Числа стоимости/токенов на 1 USDC. Затраты вычтены из NAV, не из токенов.',
        'hold — хранение; reweight — пересмотр на снимке 13 без LP;',
        'static_lp/active_lp — три пула по 10%; active_lp переносит по правилам.',
        'AI — существующий adaptive replay: ETH/cbBTC 10%, только право вето.',
        'AI и active_lp отличаются экспозицией/моментом входа: это не чистый эффект AI.',
        'Газ 0,01% за вход/перенос; AI 0,001% за допустимое решение, не реальный счёт.',
        'Обмен: reweight/AI 0,1% оборота; active_lp ставка пула + 0,05%.',
        'LP: глобальные счётчики минус 10%; снимки не дают точных комиссий/покрытия.',
        'Создание менеджера, исходные покупки и выход не включены; USDC = $1.',
        'Четыре ранних окна — описательная выборка; декабрь использован в разработке.',
    ]
    for window in report['windows']:
        lines.append(f"\nОкно {window['number']}: {window['start_utc']} — {window['end_utc']}")
        for name in ('hold', 'reweight', 'static_lp', 'active_lp', 'ai'):
            row = window['strategies'][name]
            if row['status'] != 'available':
                lines.append(f"{name}: НЕТ ДАННЫХ — {row['reason']}")
                continue
            lines.append(
                f"{name}: результат {row['return']:.5%}; просадка {row['drawdown']:.5%}; "
                f"затраты {row['cost']:.7f}; LP-комиссии {row['fees_estimate']:.7f}; "
                f"рабочая доля {row['working']:.3%}; покрытие {row['coverage']:.3%}; "
                f"переносы {row['moves']}; оборот {row['turnover']:.5%}; "
                f"ETH/cbBTC/USDC {row['tokens_gross']}; Δ к hold {row['token_delta_vs_hold']}; "
                f"конечные веса {row['final_weights_gross']}"
            )
    lines.append('\nСравнения (доли начального капитала, не годовые): ' +
                 json.dumps(report['comparisons'], ensure_ascii=False, sort_keys=True))
    lines.append('SHA256 архива: ' + json.dumps(report['archive_sha256'], sort_keys=True))
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--json', action='store_true', help='machine-readable comparison')
    args = parser.parse_args()
    report = build_report()
    print(json.dumps(report, ensure_ascii=False, sort_keys=True) if args.json else render(report))


if __name__ == '__main__':
    main()
