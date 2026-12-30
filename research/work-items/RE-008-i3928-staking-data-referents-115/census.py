#!/usr/bin/env python3
"""Data referents of the counted staking function inventory (#3928, #11363).

census.py            print the summary
census.py --write    also write referents.tsv and summary.json

For every counted row of RE-008-i3928-staking-function-inventory-115 (sets A, B, C, M, P, T) take each
rip-relative operand the owners decoder records (lea, mem, branch) whose target lies outside .text, and
look the target address up in the data-window registry (research/data-windows.json and its shards).
A referent is staking-only when every function in #115 that references it is a counted staking row.
Repo-relative, read-only apart from --write.
"""
import bisect, collections, csv, json, sys
from pathlib import Path

PKT = Path(__file__).resolve().parent
ROOT = PKT.parents[2]
INV = ROOT / 'research/work-items/RE-008-i3928-staking-function-inventory-115'
sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
import decode  # noqa: E402
from features import Features  # noqa: E402

COUNTED = {'A', 'B', 'C', 'M', 'P', 'T'}


def data_windows():
    idx = json.loads((ROOT / 'research/data-windows.json').read_text(encoding="utf-8"))
    ws = list(idx['data_windows'])
    for shard in idx['shards']:
        d = json.loads((ROOT / shard).read_text(encoding="utf-8"))
        ws += d.get('data_windows', d.get('windows', []))
    ws = [w for w in ws if w.get('target') == 'node115' and 'address' in w]
    ws.sort(key=lambda w: w['address'])
    return ws


def code_components():
    idx = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    ws = list(idx['windows'])
    for shard in idx['shards']:
        ws += json.loads((ROOT / shard).read_text(encoding="utf-8"))['windows']
    out = collections.defaultdict(set)
    for w in ws:
        if w['target'] == 'node115':
            out[w['start']].add(w['component'])
    return out


def build(starts_set=None):
    if starts_set is None:
        with (INV / 'inventory.tsv').open() as f:
            inv = [r for r in csv.DictReader(f, delimiter='\t') if r['set'] in COUNTED]
        mine = {int(r['start_va'], 16) for r in inv}
    else:
        mine = set(starts_set)
    build.inventory_starts = sorted(hex(x) for x in mine)
    img = decode.Image()
    F = Features(img, decode.load())
    secs = sorted((base, base + length, name) for name, (base, _, length, _) in img.sections.items() if base)
    starts = [s[0] for s in secs]

    def section(va):
        i = bisect.bisect_right(starts, va) - 1
        return secs[i][2] if i >= 0 and va < secs[i][1] else None

    refs = collections.defaultdict(set)
    kinds = collections.defaultdict(set)
    for f in F.functions:
        for _, kind, to in f[5]:
            s = section(to)
            if s and s != '.text':
                refs[to].add(f[0])
                kinds[to].add(kind)
    dw = data_windows()
    dstart = [w['address'] for w in dw]

    def cover(va):
        """Data windows do not overlap (overlaps.py), so only the last window starting at or below va can hold it."""
        i = bisect.bisect_right(dstart, va) - 1
        return [dw[i]] if i >= 0 and va < dw[i]['address'] + dw[i]['size'] else []

    code = code_components()
    targets = sorted(refs)
    reverse = []
    for w in dw:
        if w.get('component') != 'staking':
            continue
        lo = bisect.bisect_left(targets, w['address'])
        hi = bisect.bisect_left(targets, w['address'] + w['size'])
        users = set().union(*(refs[t] for t in targets[lo:hi])) if hi > lo else set()
        comps = sorted({c for u in users - mine for c in code.get(u, ())})
        reverse.append({'id': w['id'], 'address': hex(w['address']), 'size': w['size'], 'section': w.get('section', ''),
                        'staking_users': len(users & mine), 'other_users': len(users - mine),
                        'other_user_components': ','.join(comps)})
    build.reverse = reverse
    rows = []
    for va in sorted(t for t, users in refs.items() if users & mine):
        users = refs[va]
        hits = cover(va)
        others = sorted(users - mine)
        other_comp = sorted({c for u in others for c in code.get(u, ())})
        rows.append({
            'va': hex(va), 'section': section(va), 'kinds': ','.join(sorted(kinds[va])),
            'staking_users': len(users & mine), 'other_users': len(others),
            'other_user_components': ','.join(other_comp) or ('-' if not others else 'unregistered'),
            'staking_only': int(not others),
            'window': ';'.join(w['id'] for w in hits), 'window_component': ';'.join(sorted({w['component'] for w in hits})),
        })
    return rows


def summarize(rows):
    s = collections.defaultdict(collections.Counter)
    for r in rows:
        k = s[r['section']]
        k['referents'] += 1
        k['covered'] += bool(r['window'])
        k['staking_only'] += r['staking_only']
        k['staking_only_covered'] += r['staking_only'] and bool(r['window'])
        k['staking_only_covered_by_staking'] += r['staking_only'] and 'staking' in r['window_component'].split(';')
        k['staking_only_covered_by_other'] += r['staking_only'] and bool(r['window']) and 'staking' not in r['window_component'].split(';')
    tot = collections.Counter()
    for k in s.values():
        tot.update(k)
    rev = collections.Counter()
    for r in getattr(build, 'reverse', []):
        rev['staking_windows'] += 1
        rev['staking_windows_bytes'] += r['size']
        key = 'referenced_by_staking' if r['staking_users'] else ('referenced_by_others_only' if r['other_users'] else 'no_rip_relative_reference')
        rev[key] += 1
        rev[key + '_bytes'] += r['size']
    out = {'by_section': {k: dict(v) for k, v in sorted(s.items())}, 'total': dict(tot), 'staking_data_windows': dict(rev)}
    if hasattr(build, 'inventory_starts'):
        out['inventory_starts'] = build.inventory_starts
    return out


def main():
    rows = build()
    summary = summarize(rows)
    print(json.dumps(summary, indent=1))
    if '--write' in sys.argv:
        with (PKT / 'referents.tsv').open('w') as f:
            f.write('\t'.join(rows[0]) + '\n')
            for r in rows:
                f.write('\t'.join(str(v) for v in r.values()) + '\n')
        with (PKT / 'staking-windows.tsv').open('w') as f:
            f.write('\t'.join(build.reverse[0]) + '\n')
            for r in build.reverse:
                f.write('\t'.join(str(v) for v in r.values()) + '\n')
        (PKT / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n', encoding="utf-8")


if __name__ == '__main__':
    main()
