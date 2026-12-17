#!/usr/bin/env python3
# MIT. Cross-check the three RE-006 BTreeMap byte-match packets against the byte-window registry.
"""Report which windows of the RE-006 BTreeMap packets the byte registry already holds.

Usage (repo root):
  python3 research/work-items/RE-006-node115-btree-registry-overlap/overlap.py          # check overlap.json
  python3 research/work-items/RE-006-node115-btree-registry-overlap/overlap.py --write  # regenerate
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

HERE = Path(__file__).resolve().parent
PACKETS = [
    'RE-006-node115-btree-search-byte-matches',
    'RE-006-node115-btree-helper-byte-matches',
    'RE-006-node115-btree-mutation-byte-matches',
]


def packet_windows(name):
    rec = json.loads((ROOT / 'research/work-items' / name / 'records.json').read_text())
    out = []
    for w in rec['windows']:
        s, e = int(w['start'], 16), int(w['end'], 16)
        raw = w.get('raw_equal_bytes', e - s) == e - s
        out.append((s, e, raw))
    return out


def build():
    reg = byte_progress.load_registry(ROOT)
    regw = [w for w in reg['windows'] if w.get('target') == 'node115']
    by_extent = {}
    for w in regw:
        by_extent.setdefault((w['start'], w['end']), []).append(w)
    starts = sorted((w['start'], w['end'], w['id']) for w in regw)
    result = {'registry': 'research/byte-windows.json (with shards, node115 windows only)',
              'registry_node115_windows': len(regw), 'packets': []}
    for name in PACKETS:
        rows = []
        for s, e, raw in packet_windows(name):
            exact = [w for w in by_extent.get((s, e), [])
                     if name not in json.dumps(w.get('source', {})) + str(w.get('evidence', ''))]
            partial = [i for (a, b, i) in starts if a < e and b > s and (a, b) != (s, e)]
            rows.append({
                'start': hex(s), 'end': hex(e), 'size': e - s, 'packet_raw_equal': raw,
                'registered_exact': sorted(w['id'] for w in exact),
                'registered_raw_equal': any(w.get('source', {}).get('body_sha256') == w.get('target_body_sha256') for w in exact),
                'registered_overlapping_other_extent': sorted(partial),
            })
        new = [r for r in rows if not r['registered_exact'] and not r['registered_overlapping_other_extent']]
        result['packets'].append({
            'work_item': name,
            'windows': len(rows), 'bytes': sum(r['size'] for r in rows),
            'already_registered_windows': sum(1 for r in rows if r['registered_exact']),
            'already_registered_bytes': sum(r['size'] for r in rows if r['registered_exact']),
            'already_registered_source_sha_equal_target_windows': sum(1 for r in rows if r['registered_raw_equal']),
            'net_new_windows': len(new), 'net_new_bytes': sum(r['size'] for r in new),
            'net_new': [r['start'] + '..' + r['end'] for r in new],
            'rows': rows,
        })
    return result


def main():
    res = build()
    path = HERE / 'overlap.json'
    text = json.dumps(res, indent=1, sort_keys=True) + '\n'
    for p in res['packets']:
        print(p['work_item'], 'windows', p['windows'], 'bytes', p['bytes'],
              'registered', p['already_registered_windows'], p['already_registered_bytes'],
              'registered_raw_equal', p['already_registered_source_sha_equal_target_windows'],
              'net_new', p['net_new_windows'], p['net_new_bytes'], p['net_new'])
    if '--write' in sys.argv:
        path.write_text(text)
        return 0
    old = json.loads(path.read_text())
    for o, n in zip(old['packets'], res['packets']):
        for r in o['rows']:
            m = next(x for x in n['rows'] if x['start'] == r['start'])
            missing = set(r['registered_exact']) - set(m['registered_exact'])
            if missing:
                print('registered window disappeared:', r['start'], sorted(missing))
                return 1
    print('overlap.json consistent: every recorded registry id still present')
    return 0


if __name__ == '__main__':
    sys.exit(main())
