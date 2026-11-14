#!/usr/bin/env python3
"""Generate the Chapter 7 tables, pgfplots data and value macros.

Reads the Chapter 6 experiment results (read-only) and writes, into the thesis
directory, tables/ch7-*.tex, figures/data/ch7-*.dat and tables/ch7-macros.tex.
Uses the Python standard library only. The same inputs give byte-identical
outputs. Nothing is written unless every check passes.

Usage: scripts/analyze-results.py [--results DIR] [--thesis DIR]
"""
import argparse
import csv
import json
import math
import os
import re
import sys

NS = (1, 4, 16, 64, 256, 1024, 2016)
GROUPED = NS[1:]
CONFIGS = {19: 784931, 21: 3139724, 23: 12558895}  # P -> M of the experiments
PS = tuple(sorted(CONFIGS))
BASE_P = 19
EXPECTED_BASELINE = 532161080  # C_filter^(1) in bytes, from Chapter 6
START, END = 903168, 929375
B = END - START + 1
WS = (10, 100, 1000)
AS = (0, 5, 50, 500)
DISTS = ('clustered', 'dispersed')
TIMING_FIELDS = ('query_ns_level1', 'query_ns_level2', 'construct_ns_group',
                 'construct_ns_block', 'timing_repeats')
INT_FIELDS = ('w', 'B', 'G', 'G_plus', 'Q_G', 'Q_B', 'C_group', 'C_level2', 'C_filter',
              'C_filter_baseline', 'relevant_groups', 'FP_G', 'relevant_blocks',
              'candidate_blocks', 'FP_B', 'C_blocks_true', 'C_blocks_false', 'C_comm',
              'query_ns_level1', 'query_ns_level2', 'construct_ns_group',
              'construct_ns_block', 'timing_repeats', 'group_size', 'p', 'm',
              'start_height', 'end_height')
# Categories of Section 7 tables: name -> predicate on a profile.
CATEGORIES = (
    ('all', lambda p: True),
    ('w10', lambda p: p['w'] == 10),
    ('w100', lambda p: p['w'] == 100),
    ('w1000', lambda p: p['w'] == 1000),
    ('a0', lambda p: p['a'] == 0),
    ('a5', lambda p: p['a'] == 5),
    ('a50', lambda p: p['a'] == 50),
    ('a500', lambda p: p['a'] == 500),
    ('clustered', lambda p: p['dist'] == 'clustered'),
    ('dispersed', lambda p: p['dist'] == 'dispersed'),
)
CATEGORY_LABELS = {
    'all': 'All sets', 'w10': '$w=10$', 'w100': '$w=100$', 'w1000': '$w=1000$',
    'a0': '$a=0$', 'a5': '$a=5$', 'a50': '$a=50$', 'a500': '$a=500$',
    'clustered': 'Clustered', 'dispersed': 'Dispersed',
}


class CheckError(Exception):
    pass


def check(condition, message):
    if not condition:
        raise CheckError(message)


def read_csv(path):
    with open(path, newline='') as f:
        return list(csv.DictReader(f))


def parse_time(path):
    with open(path) as f:
        text = f.read()
    exit_status = re.search(r'Exit status: (\d+)', text)
    max_rss = re.search(r'Maximum resident set size \(kbytes\): (\d+)', text)
    check(exit_status and max_rss, f'{path}: exit status or maximum RSS missing')
    # GNU time reports ru_maxrss, which Linux gives in KiB.
    return {'exit': int(exit_status.group(1)), 'rss_bytes': int(max_rss.group(1)) * 1024}


def load(results):
    profiles = {}
    for r in read_csv(os.path.join(results, 'profiles-manifest.csv')):
        profiles[r['name']] = {
            'w': int(r['w']), 'a': int(r['a']), 'dist': r['distribution'], 'seed': int(r['seed_index']),
            'selected': [int(h) for h in r['selected_heights'].split(';') if h],
            'skipped': [int(h) for h in r['skipped_heights'].split(';') if h],
        }
    runs = {}
    for n in NS:
        base = os.path.join(results, 'exp', f'exp-n{n}')
        rows = read_csv(base + '.csv')
        for r in rows:
            for field in INT_FIELDS:
                r[field] = int(r[field])
        groups = read_csv(base + '-groups.csv')
        for g in groups:
            for field in g:
                g[field] = int(g[field])
        with open(base + '.manifest.json') as f:
            manifest = json.load(f)
        runs[n] = {'rows': rows, 'groups': groups, 'manifest': manifest, 'time': parse_time(base + '.time')}
    previous = read_csv(os.path.join(results, 'exp-n1-p19.csv'))
    with open(os.path.join(results, 'n1-903168-929375.out')) as f:
        core_log = f.read()
    # Smoke test: one real script of the interval (set "one-real").
    smoke = [r for r in read_csv(os.path.join(results, 'smoke-n1.csv')) if r['set_name'] == 'one-real']
    check(len(smoke) == 1, 'smoke-n1.csv: set one-real missing or repeated')
    smoke = smoke[0]
    check((int(smoke['start_height']), int(smoke['end_height'])) == (START, END) and smoke['w'] == '1',
          'smoke-n1.csv: one-real is not a single script over the experimental interval')
    runs[1]['smoke_real_blocks'] = int(smoke['relevant_blocks'])
    return profiles, runs, previous, core_log


def validate(profiles, runs, previous, core_log):
    """Refuses inconsistent data; returns the correctness facts for the text."""
    facts = {}
    check(len(profiles) > 0, 'profiles manifest is empty')
    for name, p in profiles.items():
        check(len(p['selected']) == p['a'], f'{name}: {len(p["selected"])} selected heights, a = {p["a"]}')
    commits = {runs[n]['manifest']['commit'] for n in NS}
    check(len(commits) == 1, f'run manifests name different commits: {sorted(commits)}')
    facts['commit'] = commits.pop()
    for n in NS:
        run, rows = runs[n], runs[n]['rows']
        manifest = run['manifest']
        check(run['time']['exit'] == 0, f'N={n}: exit status {run["time"]["exit"]}')
        check(manifest['group_size'] == n, f'N={n}: manifest group size {manifest["group_size"]}')
        check((manifest['start_height'], manifest['end_height']) == (START, END), f'N={n}: manifest interval')
        params = [(c['p'], c['m']) for c in manifest['filter_params']]
        want = [(BASE_P, CONFIGS[BASE_P])] if n == 1 else [(p, CONFIGS[p]) for p in PS]
        check(params == want, f'N={n}: manifest filter params {params}')
        seen = set()
        for r in rows:
            name = r['set_name']
            check(name in profiles, f'N={n}: unknown set {name}')
            check((r['p'], r['m']) in want, f'N={n} {name}: unexpected P={r["p"]} M={r["m"]}')
            check((name, r['p']) not in seen, f'N={n}: {name} P={r["p"]} appears twice')
            seen.add((name, r['p']))
            check(r['group_size'] == n and r['start_height'] == START and r['end_height'] == END,
                  f'N={n} {name}: wrong group size or interval')
            check(r['relevant_blocks'] == profiles[name]['a'],
                  f'N={n} {name} P={r["p"]}: relevant_blocks {r["relevant_blocks"]} != a {profiles[name]["a"]}')
            check(r['C_filter_baseline'] == EXPECTED_BASELINE,
                  f'N={n} {name} P={r["p"]}: C_filter_baseline {r["C_filter_baseline"]} != {EXPECTED_BASELINE}')
            check(r['B'] == B and r['w'] == profiles[name]['w'], f'N={n} {name}: B or w differs')
            check(r['C_comm'] == r['C_filter'] + r['C_blocks_true'] + r['C_blocks_false']
                  and r['C_filter'] == r['C_group'] + r['C_level2'], f'N={n} {name}: cost columns do not add up')
        check(len(seen) == len(profiles) * len(want), f'N={n}: {len(seen)} rows, want {len(profiles) * len(want)}')
        for p, m in want:
            group_rows = [g for g in run['groups'] if g['p'] == p]
            filter_bytes = sum(g['filter_bytes'] for g in group_rows)
            check(sum(g['blocks'] for g in group_rows) == B, f'N={n} P={p}: group file does not cover {B} blocks')
            if n == 1:
                check(filter_bytes == EXPECTED_BASELINE, f'N=1: group file filter bytes {filter_bytes}')
            else:
                c_group = {r['C_group'] for r in rows if r['p'] == p}
                check(c_group == {filter_bytes}, f'N={n} P={p}: C_group {c_group} != group file {filter_bytes}')
                check({r['G'] for r in rows if r['p'] == p} == {len(group_rows)}, f'N={n} P={p}: G differs')
    # Ground truth must not depend on N or P.
    truth = {}
    for n in NS:
        for r in runs[n]['rows']:
            key = (r['relevant_blocks'], r['C_blocks_true'])
            check(truth.setdefault(r['set_name'], key) == key, f'{r["set_name"]}: ground truth differs at N={n} P={r["p"]}')
    for n in GROUPED:
        for name in profiles:
            counts = {r['relevant_groups'] for r in runs[n]['rows'] if r['set_name'] == name}
            check(len(counts) == 1, f'N={n} {name}: relevant groups differ between P')
    facts['relevant_total'] = sum(p['a'] for p in profiles.values())
    # Core comparison of the BIP158 filters over the interval.
    matched = {int(h) for h in re.findall(r'^block (\d+): MATCH$', core_log, re.M)}
    failed = re.findall(r'^block \d+: (?:MISMATCH|REFERENCE UNAVAILABLE)', core_log, re.M)
    check(matched == set(range(START, END + 1)), f'Core log: {len(matched)} matched heights, want {B}')
    check(not failed, f'Core log: {len(failed)} mismatched or unavailable blocks')
    facts['core_match'] = len(matched)
    # Repetition of the N=1 run.
    current = {r['set_name']: r for r in runs[1]['rows']}
    compared = [f for f in previous[0] if f not in TIMING_FIELDS]
    check(len(previous) == len(current), 'exp-n1-p19.csv has a different number of rows')
    for old in previous:
        new = current[old['set_name']]
        for field in compared:
            check(str(new[field]) == old[field], f'N=1 repetition: {old["set_name"]} {field} differs')
    facts['rep_rows'], facts['rep_fields'] = len(previous), len(compared)
    # Skipped heights of the profile generator.
    occurrences = [h for p in profiles.values() for h in p['skipped']]
    distinct = sorted(set(occurrences))
    tx = {g['start_height']: g['transactions'] for g in runs[1]['groups']}
    coinbase_only = [h for h in distinct if tx[h] == 1]
    larger = [h for h in distinct if tx[h] > 1]
    facts.update(skip_occurrences=len(occurrences), skip_sets=sum(1 for p in profiles.values() if p['skipped']),
                 skip_blocks=len(distinct), skip_coinbase=len(coinbase_only), skip_large=len(larger),
                 skip_large_tx_min=min((tx[h] for h in larger), default=0),
                 skip_large_tx_max=max((tx[h] for h in larger), default=0))
    return facts


# Formatting. Thousands separators follow the thesis text ("26{,}208").
def fint(value):
    return f'{value:,}'.replace(',', '{,}')


def fdec(value, digits):
    return f'{value:,.{digits}f}'.replace(',', '{,}')


def mb(value):
    return value / 1e6


def seconds(ns):
    return ns / 1e9


def ratio_of_sums(rows, base, names):
    return sum(rows[s]['C_comm'] for s in names) / sum(base[s]['C_comm'] for s in names)


class Output:
    def __init__(self):
        self.files = {}
        self.macros = []

    def macro(self, key, value):
        check(re.fullmatch(r'[a-z0-9-]+', key) is not None, f'bad macro key {key}')
        self.macros.append((key, value))

    def table(self, name, spec, lines):
        body = [r'\begin{tabular}{' + spec + '}', r'\toprule'] + lines + [r'\bottomrule', r'\end{tabular}']
        self.files[f'tables/ch7-{name}.tex'] = '% Generated by scripts/analyze-results.py; do not edit.\n' + '\n'.join(body) + '\n'

    def data(self, name, header, rows):
        lines = [' '.join(header)] + [' '.join(str(v) for v in row) for row in rows]
        self.files[f'figures/data/ch7-{name}.dat'] = '\n'.join(lines) + '\n'

    def finish(self):
        keys = [k for k, _ in self.macros]
        check(len(keys) == len(set(keys)), 'duplicate macro key')
        lines = ['% Generated by scripts/analyze-results.py; do not edit.',
                 r'\providecommand{\resdef}[2]{\expandafter\def\csname res:#1\endcsname{#2}}',
                 r'\providecommand{\resval}[1]{\ifcsname res:#1\endcsname\csname res:#1\endcsname'
                 r'\else\errmessage{Undefined result value #1}\fi}']
        lines += [r'\resdef{' + k + '}{' + v + '}' for k, v in self.macros]
        self.files['tables/ch7-macros.tex'] = '\n'.join(lines) + '\n'


def bold_min(values, digits):
    """Formats values, bold for the minimum (ties all bold)."""
    best = min(round(v, digits) for v in values)
    return [(r'\textbf{' + fdec(v, digits) + '}') if round(v, digits) == best else fdec(v, digits) for v in values]


def analyze(profiles, runs, facts):
    out = Output()
    names = sorted(profiles)
    by = {n: {(r['set_name'], r['p']): r for r in runs[n]['rows']} for n in NS}
    base = {s: by[1][(s, BASE_P)] for s in names}
    configs = [(1, BASE_P)] + [(n, p) for n in GROUPED for p in PS]
    cat_names = {c: [s for s in names if pred(profiles[s])] for c, pred in CATEGORIES}

    def rows_of(n, p):
        return {s: by[n][(s, p)] for s in names}

    def ratio(n, p, cat):
        return ratio_of_sums(rows_of(n, p), base, cat_names[cat])

    # Run and correctness facts.
    out.macro('commit', facts['commit'][:7])
    out.macro('runs', fint(len(NS)))
    out.macro('sets', fint(len(names)))
    out.macro('profiles', fint(len({(p['w'], p['a'], p['dist']) for p in profiles.values()})))
    out.macro('seeds', fint(len({p['seed'] for p in profiles.values()})))
    out.macro('rows', fint(sum(len(runs[n]['rows']) for n in NS)))
    out.macro('blocks', fint(B))
    out.macro('start', fint(START))
    out.macro('end', fint(END))
    out.macro('repeats', fint(runs[1]['rows'][0]['timing_repeats']))
    out.macro('warmup', fint(runs[1]['manifest']['timing_warmup']))
    for key in ('relevant_total', 'core_match', 'rep_rows', 'rep_fields', 'skip_occurrences', 'skip_sets',
                'skip_blocks', 'skip_coinbase', 'skip_large', 'skip_large_tx_min', 'skip_large_tx_max'):
        out.macro(key.replace('_', '-'), fint(facts[key]))
    for p in PS:
        out.macro(f'm-p{p}', fint(CONFIGS[p]))

    # Dataset statistics (Section 6.1) from the per-group files.
    blocks = runs[1]['groups']
    out.macro('baseline-mb', fdec(mb(EXPECTED_BASELINE), 1))
    out.macro('transactions', fint(sum(g['transactions'] for g in blocks)))
    out.macro('input-occurrences', fint(sum(g['input_occurrences'] for g in blocks)))
    out.macro('output-occurrences', fint(sum(g['output_occurrences'] for g in blocks)))
    out.macro('unique-per-block-mean', fint(round(sum(g['unique_elements'] for g in blocks) / len(blocks))))
    out.macro('block-bytes-gb', fdec(sum(g['block_bytes'] for g in blocks) / 1e9, 1))
    total_n1 = sum(g['unique_elements'] for g in blocks)
    lines = [r'$N$ & Filters & Mean $n$ per filter & Total $n$ & Relative to $N=1$ (\%)\\', r'\midrule']
    for n in NS:
        gs = [g for g in runs[n]['groups'] if g['p'] == BASE_P]
        total = sum(g['unique_elements'] for g in gs)
        lines.append(f'{n} & {fint(len(gs))} & {fint(round(total / len(gs)))} & {fint(total)} & '
                     f'{fdec(100 * total / total_n1, 1)}\\\\')
        out.macro(f'total-n-pct-n{n}', fdec(100 * total / total_n1, 1))
    out.table('dataset', 'rrrrr', lines)

    # Filter size vs N and P.
    lines = [r' & & \multicolumn{2}{c}{$P=19$} & \multicolumn{2}{c}{$P=21$} & \multicolumn{2}{c}{$P=23$}\\',
             r'\cmidrule(lr){3-4}\cmidrule(lr){5-6}\cmidrule(lr){7-8}',
             r'$N$ & $G$ & MB & \% & MB & \% & MB & \%\\', r'\midrule',
             f'1 & -- & {fdec(mb(EXPECTED_BASELINE), 1)} & 100.0 & -- & -- & -- & --\\\\']
    size_rows = []
    for n in GROUPED:
        cells, pct = [], []
        for p in PS:
            c_group = by[n][(names[0], p)]['C_group']
            share = 100 * c_group / EXPECTED_BASELINE
            cells += [fdec(mb(c_group), 1), fdec(share, 1)]
            pct.append(f'{share:.2f}')  # data files: no LaTeX separators
            out.macro(f'cgrp-pct-n{n}-p{p}', fdec(share, 1))
            out.macro(f'cgrp-mb-n{n}-p{p}', fdec(mb(c_group), 1))
        lines.append(f'{n} & {fint(by[n][(names[0], BASE_P)]["G"])} & ' + ' & '.join(cells) + r'\\')
        size_rows.append([n] + pct)
    out.table('group-size', 'rrrrrrrr', lines)
    out.data('group-size', ['N', 'p19', 'p21', 'p23'], size_rows)
    for p in PS:
        if p == BASE_P:
            continue
        growth = [fdec(100 * (by[n][(names[0], p)]['C_group'] / by[n][(names[0], BASE_P)]['C_group'] - 1), 1)
                  for n in GROUPED]
        check(len(set(growth)) == 1, f'text claim: C_group growth at P={p} differs between N: {growth}')
        out.macro(f'cgrp-growth-p{p}', growth[0])

    # False positives.
    lines = [r'$w$ & Sets & $\sum \mathrm{FP}_B$ & Mean per set & $Bw/M$\\', r'\midrule']
    for w in WS:
        sets = [s for s in names if profiles[s]['w'] == w]
        total = sum(base[s]['FP_B'] for s in sets)
        expected = B * w / CONFIGS[BASE_P]
        lines.append(f'{w} & {len(sets)} & {fint(total)} & {fdec(total / len(sets), 2)} & {fdec(expected, 2)}\\\\')
        out.macro(f'fpb-w{w}-mean', fdec(total / len(sets), 2))
        out.macro(f'fpb-w{w}-exp', fdec(expected, 2))
    out.table('fpb', 'rrrrr', lines)
    lines = [r' & \multicolumn{2}{c}{$P=19$} & \multicolumn{2}{c}{$P=21$} & \multicolumn{2}{c}{$P=23$}\\',
             r'\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-7}',
             r'$N$ & Obs. & Exp. & Obs. & Exp. & Obs. & Exp.\\', r'\midrule']
    totals = {p: [0, 0.0] for p in PS}
    for n in GROUPED:
        cells = []
        for p in PS:
            rows = rows_of(n, p)
            observed = sum(r['FP_G'] for r in rows.values())
            expected = sum(r['w'] * r['G'] / CONFIGS[p] for r in rows.values())
            totals[p][0] += observed
            totals[p][1] += expected
            cells += [fint(observed), fdec(expected, 1)]
            out.macro(f'fpg-obs-n{n}-p{p}', fint(observed))
            out.macro(f'fpg-exp-n{n}-p{p}', fdec(expected, 1))
        lines.append(f'{n} & ' + ' & '.join(cells) + r'\\')
    lines += [r'\midrule', 'Total & ' + ' & '.join(f'{fint(totals[p][0])} & {fdec(totals[p][1], 1)}' for p in PS) + r'\\']
    for p in PS:
        out.macro(f'fpg-obs-total-p{p}', fint(totals[p][0]))
        out.macro(f'fpg-exp-total-p{p}', fdec(totals[p][1], 1))
    out.table('fpg', 'rrrrrrr', lines)

    # Communication ratios.
    for n, p in configs:
        for cat, _ in CATEGORIES:
            out.macro(f'ratio-{cat}-n{n}-p{p}', fdec(ratio(n, p, cat), 3))
    grouped_configs = configs[1:]
    columns = ['all', 'w10', 'w100', 'w1000', 'a0', 'a5', 'a50', 'a500']
    formatted = {c: bold_min([ratio(n, p, c) for n, p in grouped_configs], 3) for c in columns + list(DISTS)}
    lines = [r'$N$ & $P$ & All & $w=10$ & $w=100$ & $w=1000$ & $a=0$ & $a=5$ & $a=50$ & $a=500$\\', r'\midrule']
    for i, (n, p) in enumerate(grouped_configs):
        if i and p == PS[0]:
            lines.append(r'\addlinespace')
        lines.append(f'{n} & {p} & ' + ' & '.join(formatted[c][i] for c in columns) + r'\\')
    out.table('ratio', 'rr' + 'r' * len(columns), lines)
    lines = [r' & \multicolumn{2}{c}{$P=19$} & \multicolumn{2}{c}{$P=21$} & \multicolumn{2}{c}{$P=23$}\\',
             r'\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-7}',
             r'$N$ & Clust. & Disp. & Clust. & Disp. & Clust. & Disp.\\', r'\midrule']
    for n in GROUPED:
        cells = []
        for p in PS:
            i = grouped_configs.index((n, p))
            cells += [formatted['clustered'][i], formatted['dispersed'][i]]
        lines.append(f'{n} & ' + ' & '.join(cells) + r'\\')
    out.table('ratio-dist', 'rrrrrrr', lines)
    # Parameter comparison: C_group share, FP_G and overall ratio per P.
    lines = [r' & \multicolumn{3}{c}{$C_{\mathrm{group}}/C^{(1)}_{\mathrm{filter}}$ (\%)} & '
             r'\multicolumn{3}{c}{$\sum \mathrm{FP}_G$} & \multicolumn{3}{c}{$R_{\mathrm{all}}$}\\',
             r'\cmidrule(lr){2-4}\cmidrule(lr){5-7}\cmidrule(lr){8-10}',
             r'$N$ & ' + ' & '.join(f'$P={p}$' for p in PS * 3) + r'\\', r'\midrule']
    for n in GROUPED:
        shares = [fdec(100 * by[n][(names[0], p)]['C_group'] / EXPECTED_BASELINE, 1) for p in PS]
        fps = [fint(sum(r['FP_G'] for r in rows_of(n, p).values())) for p in PS]
        ratios = [fdec(ratio(n, p, 'all'), 3) for p in PS]
        lines.append(f'{n} & ' + ' & '.join(shares + fps + ratios) + r'\\')
    out.table('params', 'r' + 'r' * 9, lines)
    lines = [r'Category & Sets & Best $N$ & Best $P$ & Ratio & $N=256$, $P=19$ & $N=2016$, $P=19$\\', r'\midrule']
    best = {}
    for cat, _ in CATEGORIES:
        value, n, p = min((round(ratio(n, p, cat), 3), n, p) for n, p in grouped_configs)
        best[cat] = (n, p)
        out.macro(f'best-{cat}-n', str(n))
        out.macro(f'best-{cat}-p', str(p))
        out.macro(f'best-{cat}-ratio', fdec(value, 3))
        out.macro(f'best-{cat}-saving', fdec(100 * (1 - ratio(n, p, cat)), 1))
        lines.append(f'{CATEGORY_LABELS[cat]} & {len(cat_names[cat])} & {n} & {p} & {fdec(value, 3)} & '
                     f'{fdec(ratio(256, BASE_P, cat), 3)} & {fdec(ratio(2016, BASE_P, cat), 3)}\\\\')
    out.table('best', 'lrrrrrr', lines)
    for cat in ('dispersed', 'a500'):
        above = [n for n in GROUPED if ratio(n, BASE_P, cat) > 1]
        out.macro(f'first-above-one-{cat}-p19', str(min(above)) if above else '--')
    # Per-profile spread over seeds (P=19).
    profile_keys = sorted({(p['w'], p['a'], DISTS.index(p['dist']) if p['dist'] in DISTS else -1, p['dist'])
                           for p in profiles.values()})
    lines = [r'$w$ & $a$ & Dist. & ' + ' & '.join(f'$N={n}$' for n in GROUPED) + r'\\', r'\midrule']
    widest = (0.0, '')
    for w, a, _, dist in profile_keys:
        sets = [s for s in names if (profiles[s]['w'], profiles[s]['a'], profiles[s]['dist']) == (w, a, dist)]
        cells = []
        for n in GROUPED:
            values = [by[n][(s, BASE_P)]['C_comm'] / base[s]['C_comm'] for s in sets]
            cells.append(f'{fdec(min(values), 3)}--{fdec(max(values), 3)}')
            spread = max(values) - min(values)
            if spread > widest[0]:
                widest = (spread, f'{w}-{a}-{dist}-{n}')
        dist_label = '--' if dist == 'none' else dist[:5] + '.'
        lines.append(f'{w} & {a} & {dist_label} & ' + ' & '.join(cells) + r'\\')
    out.table('seeds', 'rrl' + 'c' * len(GROUPED), lines)
    out.macro('seed-spread-max', fdec(widest[0], 3))
    # Figure: ratio vs N per a and distribution, P=19.
    series = [('a0', 'none')] + [(f'a{a}{d[0]}', d) for a in AS[1:] for d in DISTS]
    fig_rows = []
    for n in NS:
        row = [n]
        for label, dist in series:
            a = int(re.match(r'a(\d+)', label).group(1))
            sets = [s for s in names if profiles[s]['a'] == a and profiles[s]['dist'] == dist]
            row.append(f'{ratio_of_sums(rows_of(n, BASE_P), base, sets):.4f}')
        fig_rows.append(row)
    out.data('ratio-a', ['N'] + [label for label, _ in series], fig_rows)

    # Second-level work (P=19), means per set by activity.
    lines = [r' & \multicolumn{4}{c}{Mean $r_G$} & \multicolumn{4}{c}{Mean $C_{\mathrm{level2}}$ (MB)}\\',
             r'\cmidrule(lr){2-5}\cmidrule(lr){6-9}',
             r'$N$ & ' + ' & '.join(f'$a={a}$' for a in AS * 2) + r'\\',
             r'\midrule']
    for n in NS:
        rows = rows_of(n, BASE_P)
        r_cells, c_cells = [], []
        for a in AS:
            sets = [s for s in names if profiles[s]['a'] == a]
            if n == 1:
                r_cells.append('--')
            else:
                mean_r = sum(rows[s]['G_plus'] / rows[s]['G'] for s in sets) / len(sets)
                r_cells.append(fdec(mean_r, 3))
                out.macro(f'rg-n{n}-a{a}', fdec(mean_r, 3))
            mean_c = sum(rows[s]['C_level2'] for s in sets) / len(sets)
            c_cells.append(fdec(mb(mean_c), 1))
            out.macro(f'level2-mb-n{n}-a{a}', fdec(mb(mean_c), 1))
        lines.append(f'{n} & ' + ' & '.join(r_cells + c_cells) + r'\\')
    out.table('level2', 'rrrrrrrrr', lines)

    # True positives: relevant blocks and groups by activity and distribution.
    lines = [r' & & & \multicolumn{2}{c}{Relevant blocks} & \multicolumn{6}{c}{Relevant groups at $N=$}\\',
             r'\cmidrule(lr){4-5}\cmidrule(lr){6-11}',
             r'$a$ & Dist. & Sets & Count & MB & ' + ' & '.join(str(n) for n in GROUPED) + r'\\', r'\midrule']
    for a in AS[1:]:
        for dist in DISTS:
            sets = [s for s in names if profiles[s]['a'] == a and profiles[s]['dist'] == dist]
            relevant = sum(base[s]['relevant_blocks'] for s in sets)
            true_bytes = sum(base[s]['C_blocks_true'] for s in sets)
            groups = [sum(by[n][(s, BASE_P)]['relevant_groups'] for s in sets) for n in GROUPED]
            for n, g in zip(GROUPED, groups):
                out.macro(f'relgroups-n{n}-a{a}-{dist}', fint(g))
            lines.append(f'{a} & {dist[:5]}. & {len(sets)} & {fint(relevant)} & {fdec(mb(true_bytes), 1)} & '
                         + ' & '.join(fint(g) for g in groups) + r'\\')
    out.table('tp', 'rlrrr' + 'r' * len(GROUPED), lines)

    # Communication components (P=19), means per set.
    lines = [r'$N$ & $C_{\mathrm{group}}$ & $C_{\mathrm{level2}}$ & $C_{\mathrm{filter}}$ & '
             r'$C_{\mathrm{blocks,true}}$ & $C_{\mathrm{blocks,false}}$ & $C_{\mathrm{comm}}$\\', r'\midrule']
    for n in NS:
        rows = rows_of(n, BASE_P)
        means = [sum(rows[s][f] for s in names) / len(names)
                 for f in ('C_group', 'C_level2', 'C_filter', 'C_blocks_true', 'C_blocks_false', 'C_comm')]
        lines.append(f'{n} & ' + ' & '.join(fdec(mb(v), 1) for v in means) + r'\\')
        out.macro(f'comm-mean-mb-n{n}', fdec(mb(means[5]), 1))
        out.macro(f'blocks-false-mean-mb-n{n}', fdec(mb(means[4]), 1))
        out.macro(f'filter-mean-mb-n{n}', fdec(mb(means[2]), 1))
    out.macro('blocks-true-mean-mb', fdec(mb(sum(base[s]['C_blocks_true'] for s in names) / len(names)), 1))
    out.table('comm', 'rrrrrrr', lines)

    # Timing and memory.
    lines = [r' & \multicolumn{2}{c}{Construction (s)} & \multicolumn{2}{c}{Queries, $P=19$ (s)} & '
             r'\multicolumn{3}{c}{All queries (s)} & \\',
             r'\cmidrule(lr){2-3}\cmidrule(lr){4-5}\cmidrule(lr){6-8}',
             r'$N$ & Group & BIP158 & Level 1 & Level 2 & $P=19$ & $P=21$ & $P=23$ & Max.\ RSS (MB)\\',
             r'\midrule']
    for n in NS:
        first = runs[n]['rows'][0]
        cells = ['--' if n == 1 else fdec(seconds(first['construct_ns_group']), 1),
                 fdec(seconds(first['construct_ns_block']), 1)]
        level1 = sum(by[n][(s, BASE_P)]['query_ns_level1'] for s in names)
        level2 = sum(by[n][(s, BASE_P)]['query_ns_level2'] for s in names)
        cells += ['--' if n == 1 else fdec(seconds(level1), 1), fdec(seconds(level2), 1)]
        for p in PS:
            if n == 1 and p != BASE_P:
                cells.append('--')
                continue
            total = sum(by[n][(s, p)]['query_ns_level1'] + by[n][(s, p)]['query_ns_level2'] for s in names)
            cells.append(fdec(seconds(total), 1))
            out.macro(f'query-s-n{n}-p{p}', fdec(seconds(total), 1))
        rss = runs[n]['time']['rss_bytes']
        cells.append(fint(round(mb(rss))))
        out.macro(f'rss-mb-n{n}', fint(round(mb(rss))))
        out.macro(f'construct-group-s-n{n}', cells[0])
        out.macro(f'construct-block-s-n{n}', cells[1])
        lines.append(f'{n} & ' + ' & '.join(cells) + r'\\')
    out.table('timing', 'rrrrrrrrr', lines)
    out.macro('rss-gb-n2016', fdec(runs[2016]['time']['rss_bytes'] / 1e9, 1))

    def query_s(n, p, level=None):
        fields = ('query_ns_level1', 'query_ns_level2') if level is None else (f'query_ns_level{level}',)
        return sum(by[n][(s, p)][f] for s in names for f in fields)

    fastest = min(GROUPED, key=lambda n: query_s(n, BASE_P))
    out.macro('query-min-n-p19', str(fastest))
    block_build = [seconds(runs[n]['rows'][0]['construct_ns_block']) for n in NS]
    out.macro('construct-block-s-min', fdec(min(block_build), 1))
    out.macro('construct-block-s-max', fdec(max(block_build), 1))
    fpg_diff = {(n, p): abs(sum(r['FP_G'] - r['w'] * r['G'] / CONFIGS[p] for r in rows_of(n, p).values()))
                for n in GROUPED for p in PS}
    largest = max(fpg_diff, key=fpg_diff.get)
    out.macro('fpg-maxdiff-n', str(largest[0]))
    out.macro('fpg-maxdiff-p', str(largest[1]))
    out.macro('fpg-maxdiff-obs', fint(sum(r['FP_G'] for r in rows_of(*largest).values())))
    out.macro('fpg-maxdiff-exp', fdec(sum(r['w'] * r['G'] / CONFIGS[largest[1]] for r in rows_of(*largest).values()), 1))

    # Statements the chapter text makes; they must hold for these data.
    for n in GROUPED:
        for cat, _ in CATEGORIES:
            check(min(PS, key=lambda p: ratio(n, p, cat)) == BASE_P, f'text claim: P=19 not lowest at N={n} {cat}')
        sizes = [by[n][(names[0], p)]['C_group'] for p in PS]
        check(sizes == sorted(sizes), f'text claim: C_group not increasing with P at N={n}')
    for p in PS:
        shares = [by[n][(names[0], p)]['C_group'] for n in GROUPED]
        check(shares == sorted(shares, reverse=True), f'text claim: C_group not decreasing with N at P={p}')
    level1 = [query_s(n, BASE_P, 1) for n in GROUPED]
    level2 = [query_s(n, BASE_P, 2) for n in GROUPED]
    check(level1 == sorted(level1, reverse=True) and level2 == sorted(level2),
          'text claim: level-1 time not decreasing or level-2 time not increasing with N')
    check(all(query_s(n, BASE_P) < query_s(1, BASE_P) for n in GROUPED), 'text claim: grouped queries not faster')
    check(query_s(4, 23) > query_s(1, BASE_P), 'text claim: N=4, P=23 queries not slower than N=1')
    rss = [runs[n]['time']['rss_bytes'] for n in NS]
    check(rss == sorted(rss), 'text claim: memory not increasing with N')
    for a in AS[1:]:
        sets = [s for s in names if profiles[s]['a'] == a]
        mean_r = [sum(by[n][(s, BASE_P)]['G_plus'] / by[n][(s, BASE_P)]['G'] for s in sets) for n in GROUPED]
        check(mean_r == sorted(mean_r), f'text claim: r_G not increasing with N at a={a}')
        for n in GROUPED:
            groups = {d: sum(by[n][(s, BASE_P)]['relevant_groups'] for s in sets if profiles[s]['dist'] == d)
                      for d in DISTS}
            check(groups['clustered'] <= groups['dispersed'], f'text claim: clustered above dispersed at N={n} a={a}')
    for p in PS[1:]:
        check(by[4][(names[0], p)]['C_group'] > EXPECTED_BASELINE, f'text claim: N=4 P={p} group filters not above baseline')
    for n in GROUPED:
        times = [query_s(n, p) for p in PS]
        check(times == sorted(times), f'text claim: query time not increasing with P at N={n}')
        mean_r = [sum(by[n][(s, BASE_P)]['G_plus'] / by[n][(s, BASE_P)]['G'] for s in names if profiles[s]['a'] == a)
                  / sum(1 for s in names if profiles[s]['a'] == a) for a in AS[1:]]
        check(mean_r == sorted(mean_r), f'text claim: r_G not increasing with a at N={n}')
        a0 = [s for s in names if profiles[s]['a'] == 0]
        check(sum(by[n][(s, BASE_P)]['C_level2'] for s in a0) / len(a0) < 1e6, f'text claim: a=0 C_level2 >= 1 MB at N={n}')
    false_bytes = [sum(by[n][(s, BASE_P)]['C_blocks_false'] for s in names) for n in NS]
    check(min(false_bytes) == false_bytes[1] and false_bytes[1:] == sorted(false_bytes[1:]),
          'text claim: C_blocks_false not lowest at N=4 and rising after it')
    check('dispersed' in widest[1], 'text claim: widest seed range not in a dispersed profile')
    above = [n for n in GROUPED if ratio(n, BASE_P, 'dispersed') > 1]
    check(above and all(n in above for n in GROUPED if n >= min(above)), 'text claim: dispersed ratio not above one from its first N')
    # Values used by the discussion in Chapter 8.
    out.macro('block-filter-mean-kb', fdec(EXPECTED_BASELINE / B / 1e3, 1))
    out.macro('smoke-real-blocks', fint(runs[1]['smoke_real_blocks']))
    extra_min, saved_max = None, None
    for n in GROUPED:
        out.macro(f'groups-n{n}', fint(by[n][(names[0], BASE_P)]['G']))
        for p in PS[1:]:
            extra = sum(by[n][(s, p)]['C_group'] - by[n][(s, BASE_P)]['C_group'] for s in names) / len(names)
            saved = sum(by[n][(s, BASE_P)]['C_level2'] + by[n][(s, BASE_P)]['C_blocks_false']
                        - by[n][(s, p)]['C_level2'] - by[n][(s, p)]['C_blocks_false'] for s in names) / len(names)
            check(extra > saved, f'text claim: P={p} saves more than it adds at N={n}')
            out.macro(f'p-extra-group-mb-n{n}-p{p}', fdec(mb(extra), 1))
            out.macro(f'p-saved-mb-n{n}-p{p}', fdec(mb(saved), 1))
            extra_min = extra if extra_min is None else min(extra_min, extra)
            saved_max = saved if saved_max is None else max(saved_max, saved)
    out.macro('p-extra-group-mb-min', fdec(mb(extra_min), 1))
    out.macro('p-saved-mb-max', fdec(mb(saved_max), 1))
    for n in GROUPED:
        gap = abs(sum(g['unique_elements'] for g in runs[n]['groups'] if g['p'] == BASE_P) / total_n1
                  - by[n][(names[0], BASE_P)]['C_group'] / EXPECTED_BASELINE)
        check(gap < 0.01, f'text claim: C_group share and element share differ by {gap:.3f} at N={n}')
    w1000 = [s for s in names if profiles[s]['w'] == 1000]
    for n in NS:
        out.macro(f'fpb-w1000-mean-n{n}', fdec(sum(by[n][(s, BASE_P)]['FP_B'] for s in w1000) / len(w1000), 2))
        out.macro(f'blocks-false-w1000-mb-n{n}',
                  fdec(mb(sum(by[n][(s, BASE_P)]['C_blocks_false'] for s in w1000) / len(w1000)), 1))
        if n > 1:
            check(sum(by[n][(s, BASE_P)]['FP_B'] for s in w1000) < sum(base[s]['FP_B'] for s in w1000),
                  f'text claim: w=1000 FP_B not below N=1 at N={n}')
            out.macro(f'fpg-exp-perset-w1000-n{n}', fdec(1000 * by[n][(names[0], BASE_P)]['G'] / CONFIGS[BASE_P], 2))
    lam = sum(r['w'] * r['G'] / CONFIGS[largest[1]] for r in rows_of(*largest).values())
    k = sum(r['FP_G'] for r in rows_of(*largest).values())
    terms = [math.exp(i * math.log(lam) - lam - math.lgamma(i + 1)) for i in range(k + 1)]
    tail = sum(terms) if k < lam else 1 - sum(terms[:-1])
    out.macro('fpg-maxdiff-poisson', fdec(tail, 3))
    out.macro('fpg-cells', fint(len(fpg_diff)))
    a500 = [s for s in names if profiles[s]['a'] == 500]
    out.macro('sets-a500', fint(len(a500)))
    out.macro('comm-share-a500-pct', fdec(100 * sum(base[s]['C_comm'] for s in a500)
                                          / sum(base[s]['C_comm'] for s in names), 1))
    set_means, set_medians = {}, {}
    for n in GROUPED:
        per_set = sorted(by[n][(s, BASE_P)]['C_comm'] / base[s]['C_comm'] for s in names)
        set_means[n] = sum(per_set) / len(per_set)
        mid = len(per_set) // 2
        set_medians[n] = per_set[mid] if len(per_set) % 2 else (per_set[mid - 1] + per_set[mid]) / 2
        out.macro(f'ratio-setmean-n{n}-p19', fdec(set_means[n], 3))
        out.macro(f'ratio-setmedian-n{n}-p19', fdec(set_medians[n], 3))
    out.macro('best-setmean-n', str(min(GROUPED, key=set_means.get)))
    out.macro('best-setmedian-n', str(min(GROUPED, key=set_medians.get)))
    a5 = [s for s in names if profiles[s]['a'] == 5]
    out.macro('gplus-mean-n256-a5', fdec(sum(by[256][(s, BASE_P)]['G_plus'] for s in a5) / len(a5), 1))
    dispersed50 = [s for s in names if profiles[s]['a'] == 50 and profiles[s]['dist'] == 'dispersed']
    check(all(by[2016][(s, BASE_P)]['relevant_groups'] == by[2016][(s, BASE_P)]['G'] for s in dispersed50),
          'text claim: not every N=2016 group of the dispersed a=50 sets is relevant')
    check(best['all'] == (256, BASE_P) and best['a0'][0] == 2016 and best['clustered'][0] == 2016,
          'text claim: best configurations changed')
    check(ratio(2016, BASE_P, 'dispersed') > 1 and ratio(2016, BASE_P, 'a500') > ratio(*best['a500'], 'a500'),
          'text claim: N=2016 comparison changed')
    out.finish()
    return out.files


def main():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--results', default=os.path.join(here, 'results'))
    parser.add_argument('--thesis', default=os.path.join(os.path.dirname(here), 'bitcoin-thesis'))
    args = parser.parse_args()
    try:
        profiles, runs, previous, core_log = load(args.results)
        facts = validate(profiles, runs, previous, core_log)
        files = analyze(profiles, runs, facts)
    except CheckError as err:
        sys.exit(f'refusing to write outputs: {err}')
    for rel in sorted(files):
        path = os.path.join(args.thesis, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', newline='\n', encoding='utf-8') as f:
            f.write(files[rel])
        print(path)


if __name__ == '__main__':
    main()
