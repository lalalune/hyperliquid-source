"""Field visitors of action payload types that the registry files under other components. See README.md.

A window qualifies when (1) it loads a serde FIELDS slice that matches an action payload type of types.tsv
(inventory.table_users) and (2) every caller is a decoder that RE-001 function owners assigns to action-wire by the
own-type rule, with a type whose basis in RE-001 type-owners.tsv is payload. Both are read from the image and from
committed tables. --write stores payload-moves.tsv; --apply changes the registry shards and appends the moves to
RE-001 moved-windows.tsv; --self-test recomputes the table and checks that the registry carries every move.
"""
import argparse
import csv
import gzip
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
import inventory as inv  # noqa: E402

OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners'
TABLE = HERE / 'payload-moves.tsv'
COLUMNS = ['start', 'window_id', 'old_component', 'slice_type', 'caller_types', 'callers', 'old_label', 'new_label']


def owner_rows():
    with gzip.open(OWNERS / 'owners.tsv.gz', 'rt') as handle:
        return {int(r['start_va'], 16): r for r in csv.DictReader(handle, delimiter='\t')}


def payload_types():
    with (OWNERS / 'type-owners.tsv').open() as handle:
        return {r['type'] for r in csv.DictReader(handle, delimiter='\t')
                if r['owner'] == 'component:action-wire' and r['basis'] == 'payload'}


def decoder_type(row, payload):
    m = re.match(r'(\w+) \(', row.get('evidence', ''))
    ok = row.get('owner') == 'component:action-wire' and row.get('rule') == 'own-type'
    return m.group(1) if ok and m and m.group(1) in payload else None


def relabel(label, kind):
    rest = re.sub(r'^(?:(?:staking|bridge|fees|vaults|exchange|risk|orderbook) )+', '', label)
    rest = re.sub(r'^l1/\w+ \w+ (fields)', r'\1', rest)
    return f'action-wire {kind} {rest}'


def compute(g, windows):
    users = inv.table_users(g, inv.type_names())
    owners, payload = owner_rows(), payload_types()
    out = []
    for w in windows:
        s = w['start']
        if w['component'] == 'action-wire' or w.get('dependency') or s not in users:
            continue
        callers = sorted(g.callers_of.get(s, ()))
        kinds = [decoder_type(owners.get(c, {}), payload) for c in callers]
        if not callers or None in kinds:
            continue
        kind = '/'.join(sorted(set(kinds)))
        out.append({'start': hex(s), 'window_id': w['id'], 'old_component': w['component'], 'slice_type': users[s],
                    'caller_types': kind, 'callers': ' '.join(hex(c) for c in callers),
                    'old_label': w.get('label', ''), 'new_label': relabel(w.get('label', ''), kind)})
    return sorted(out, key=lambda r: int(r['start'], 16))


def stored():
    with TABLE.open() as handle:
        return list(csv.DictReader(handle, delimiter='\t'))


def live_windows():
    sys.path.insert(0, str(OWNERS))
    import byte_progress
    from moved import restore
    windows = [w for w in byte_progress.load_registry(ROOT, 'research/byte-windows.json')['windows']
               if w['target'] == 'node115']
    return windows, restore(windows)


def apply(rows):
    by_id = {r['window_id']: r for r in rows}
    for path in sorted((ROOT / 'research/byte-windows').glob('*.json')):
        doc = json.loads(path.read_text())
        hit = False
        for w in doc['windows']:
            r = by_id.get(w.get('id'))
            if r and w['component'] == r['old_component']:
                w['component'], w['label'] = 'action-wire', r['new_label']
                hit = True
        if hit:
            text = path.read_text()
            indent = 1 if text.startswith('{\n ') else None
            path.write_text(json.dumps(doc, indent=indent, separators=(',', ':') if indent is None else None, sort_keys=True) + ('\n' if text.endswith('\n') else ''))
    with (OWNERS / 'moved-windows.tsv').open('a', newline='') as handle:
        out = csv.writer(handle, delimiter='\t', lineterminator='\n')
        for r in rows:
            out.writerow([r['start'], r['window_id'], r['old_component'], '', 'action-wire', '', r['old_label']])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--apply', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    sys.path.insert(0, str(OWNERS))
    g = inv.Graph((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    live, before = live_windows()
    rows = compute(g, before)
    if args.write:
        inv.put('payload-moves.tsv', COLUMNS, rows)
    if args.apply:
        apply(rows)
        live, before = live_windows()
    same = stored() == rows
    now = {w['id']: w for w in live}
    carried = sum(now[r['window_id']]['component'] == 'action-wire' and now[r['window_id']]['label'] == r['new_label']
                  for r in rows)
    by = {}
    for r in rows:
        by.setdefault(r['old_component'], []).append(r)
    for comp, rs in sorted(by.items()):
        print('from', comp, len(rs), 'windows', sum(int(now[r['window_id']]['end']) - int(now[r['window_id']]['start'])
                                                  for r in rs), 'bytes')
    for r in rows:
        print('move', r['start'], r['old_component'], r['slice_type'], r['caller_types'], r['callers'])
    print('payload moves', len(rows), 'table', 'matches' if same else 'DIFFERS', 'registry carries', carried)
    sys.exit(not (same and (carried == len(rows) or not args.self_test)))


if __name__ == '__main__':
    main()
