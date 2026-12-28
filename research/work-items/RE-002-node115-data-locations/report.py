#!/usr/bin/env python3
"""Per-window data comparison of the baseline and release-variant rebuilds (see rebuild.py).

A window is in scope when its rebuilt function pairs with the node FDE and every data difference that
../RE-002-node115-data-objects/compare.py explained is a panic location (the selection of location-differences.tsv).
data_equal is true when, in the variant rebuild, every data object the function references equals the node's.
Writes windows.tsv and results.json. Reads the compare pickles under work/; changes no registry window.
"""
import collections
import json
from pathlib import Path
import pickle
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'research/work-items/RE-002-node115-data-objects'))
import scan  # noqa: E402

RANK = {'equal': 3, 'open': 2, 'callee': 1, 'different': 0}
VARIANTS = json.loads((HERE / 'variants.json').read_text(encoding="utf-8"))


def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    rows = list(index.get('windows', []))
    for shard in index['shards']:
        rows += json.loads((ROOT / shard).read_text(encoding="utf-8"))['windows']
    return {w['start']: w for w in rows if w.get('target') == 'node115'}


def best(tags):
    """va -> (row, tag) with the best verdict over the given builds, as the data-objects report keeps it."""
    out = {}
    for tag in tags:
        path = scan.CACHE / 'compare' / f'{tag}.pickle'
        for va, row in pickle.loads(path.read_bytes())['functions'].items():
            if va not in out or (RANK[row[0]], -row[2]) > (RANK[out[va][0][0]], -out[va][0][2]):
                out[va] = (row, tag)
    return out


def where(text):
    """Repository-relative or node-relative form of a compiled or node source path."""
    text = text.split('code_Mainnet/')[-1]
    text = re.sub(r'^.*?/\.cargo/registry/src/[^/]+/', 'crates.io/', text)
    return re.sub(r'^(/home/[^/]+/survey/[^/]+|/Users/[^/]+/[^ ]*?/work/wt-[^/]+)/', '', text)


def location_only(row):
    reasons = row[5] if len(row) > 5 else []
    return row[0] == 'different' and row[3] >= 64 and reasons and all(r[0].startswith('location') for r in reasons)


def main():
    windows = registry()
    tags = [t for t in VARIANTS if (scan.CACHE / 'compare' / f'{t}+releases.pickle').exists()]
    before, after = best(tags), best([t + '+releases' for t in tags])
    rows, moved = [], collections.Counter()
    for va, (row, tag) in sorted(before.items()):
        if va in windows and row[0] != 'equal':
            new = after.get(va)
            moved[row[0], new[0][0] if new else 'not paired'] += 1
        if va not in windows or not location_only(row):
            continue
        new, _ = after.get(va, (None, None))
        reason = row[5][0]
        rows.append({'window': windows[va]['id'], 'start': va, 'size': windows[va]['end'] - windows[va]['start'],
                     'build': tag, 'compiled_position': where(reason[1]), 'node_position': where(reason[2]),
                     'baseline': f'{row[0]} {row[2]}/{row[1]}',
                     'variant': f'{new[0]} {new[2]}/{new[1]}' if new else 'not paired',
                     'data_equal': bool(new and new[0] == 'equal'),
                     'left': '; '.join(sorted({f'{where(r[1])} vs {where(r[2])}'
                                              for r in (new[5] if new and len(new) > 5 else [])}))[:300]})
    regressions = sorted(windows[va]['id'] for va, (row, _) in before.items()
                         if va in windows and row[0] == 'equal' and (va not in after or after[va][0][0] != 'equal'))
    with (HERE / 'windows.tsv').open('w') as handle:
        keys = list(rows[0]) if rows else []
        handle.write('\t'.join(keys) + '\n')
        for r in rows:
            handle.write('\t'.join(hex(v) if k == 'start' else str(v) for k, v in r.items()) + '\n')
    per_build = collections.Counter((r['build'], r['data_equal']) for r in rows)
    out = {'target_sha256': scan.SHA256, 'builds': tags,
           'location_only_windows': len(rows), 'data_equal': sum(r['data_equal'] for r in rows),
           'data_equal_bytes': sum(r['size'] for r in rows if r['data_equal']),
           'by_build': {t: {'windows': per_build[t, True] + per_build[t, False], 'data_equal': per_build[t, True]} for t in tags},
           'registered_not_equal_before_to_after': {f'{a} -> {b}': n for (a, b), n in sorted(moved.items())},
           'equal_before_not_equal_after': regressions}
    (HERE / 'results.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    print({k: v for k, v in out.items() if k not in ('equal_before_not_equal_after',)}, 'regressions', len(regressions))


if __name__ == '__main__':
    main()
