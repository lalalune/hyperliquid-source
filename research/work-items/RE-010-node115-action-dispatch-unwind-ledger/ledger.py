"""RE-010 #3924: unwind status of every registered action-dispatch window of node 115, from committed evidence only.

Sources, each a committed packet whose own verifier compares a compiled unwind record with the node's:
  RE-002-node115-unwind-comparison/results.tsv  bulk survey; result equal, padding (four extra trailing DW_CFA_nop on
                                                one side only) or call-site-ranges, keyed by FDE start;
  RE-010-node115-dispatch-unwind/records.json   105 FDEs; its verify.py requires CIE, CFI and LSDA equal to a compiled
                                                object of the same text (records[] start/end);
  RE-010-node115-wrapper-unwind/frames.json     180 wrapper frames; rows[] va and result (equal or padding), checked by
                                                its replay.py against fresh rustc frames;
  objects.tsv (this packet's collect.py)        objects compiled by the open packets' own verifiers, compared by
                                                the survey's compare.py (source named collect.py:<packet>).
  FRAMES (packet census/comparison files)      records holding compiled_frame and target_frame, written by
                                                verifiers that link the harness and check the frame themselves;
                                                equal when tools/unwind_compare_115.FIELDS are equal, padding when
                                                only the trailing DW_CFA_nop of the call frame program differs.
--refresh takes the action-dispatch windows of the live registry (research/byte-windows.json and its shards) and
writes ledger.tsv and summary.json. Without it, the committed ledger.tsv is re-derived from the same sources for its
own window list and must be unchanged; windows added to or removed from the registry since are reported, not failed.
"""
import argparse
import csv
import io
import json
import sys
from collections import Counter
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ITEMS = PACKET.parent
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402
from byte_progress import load_registry  # noqa: E402

FRAMES = ('RE-001-node115-residual-spot-product/comparison.json', 'RE-010-node115-cancel-oid-conversion/census.json',
          'RE-010-node115-evm-action-product/census.json', 'RE-010-node115-liquidation-drop/census.json',
          'RE-010-node115-recording-endpoints/census.json', 'RE-010-node115-link-admission-pair/census.json',
          'RE-010-node115-router-cleanup-ranges/frames.json', 'RE-010-node115-dispatch-handler-frames/frames.json')
RANK = {'equal': 0, 'padding': 1}


def num(v):
    return int(v, 16) if isinstance(v, str) else int(v)


def windows():
    reg = load_registry(ROOT)
    out = {}
    for w in reg['windows']:
        if w.get('component') == 'action-dispatch':
            s, e = num(w['start']), num(w['end'])
            out[s] = (e, w['id'], w.get('evidence', [''])[0] if isinstance(w.get('evidence'), list) else w.get('evidence', ''))
    return out


def sources():
    found = {}

    def put(start, end, result, name):
        found.setdefault(start, []).append((result, name, end))
    bulk = 'RE-002-node115-unwind-comparison'
    for r in csv.DictReader(open(ITEMS / bulk / 'results.tsv'), delimiter='\t'):
        put(int(r['start'], 16), None, r['result'], bulk)
    disp = 'RE-010-node115-dispatch-unwind'
    for r in json.loads((ITEMS / disp / 'records.json').read_text())['records']:
        put(int(r['start'], 16), int(r['end'], 16), 'equal', disp)
    wrap = 'RE-010-node115-wrapper-unwind'
    for r in json.loads((ITEMS / wrap / 'frames.json').read_text())['rows']:
        put(int(r['va'], 16), None, r['result'], wrap)
    # In the single-predicate link this frame has four extra CFA nops. The
    # four-predicate link checks the entire record against the same target.
    joint = 'RE-010-i3924-range-endpoints'
    data = json.loads((ITEMS / joint / 'joint.json').read_text())
    unwind.require(data['target'] == unwind.SHA256, 'range endpoint target')
    endpoint, = [r for r in data['functions'] if r['start'] == 0x4200d90]
    unwind.require(endpoint['frame'] == 'equal' and endpoint['cfa'][0] == endpoint['cfa'][1]
                   and len(bytes.fromhex(endpoint['native'])) == 249, 'joint range endpoint')
    put(endpoint['start'], endpoint['start'] + 249, 'equal', joint)
    for name in FRAMES:
        for r in frame_pairs(json.loads((ITEMS / name).read_text())):
            put(r[0], None, r[1], name.split('/')[0])
    objs = PACKET / 'objects.tsv'
    if objs.exists():
        for r in csv.DictReader(open(objs), delimiter='	'):
            put(int(r['start'], 16), None, r['result'], 'collect.py:' + r['packet'])
    return found


def frame_pairs(obj):
    """(target start, result) for each record of obj that keeps a compiled and a target unwind frame."""
    if isinstance(obj, list):
        for v in obj:
            yield from frame_pairs(v)
    elif isinstance(obj, dict):
        if isinstance(obj.get('compiled_frame'), dict) and isinstance(obj.get('target_frame'), dict):
            c, t = obj['compiled_frame'], obj['target_frame']
            diff = unwind.differences(c, t)
            if not diff:
                yield t['start'], 'equal'
            elif diff == ['cfa'] and unwind.trimmed(bytes.fromhex(c['cfa'])) == unwind.trimmed(bytes.fromhex(t['cfa'])):
                yield t['start'], 'padding'
            else:
                yield t['start'], '-'.join(diff)
        for v in obj.values():
            yield from frame_pairs(v)


def open_reasons():
    out = {}
    for r in csv.DictReader(open(ITEMS / 'RE-002-node115-unwind-comparison' / 'open.tsv'), delimiter='\t'):
        for s in r['starts'].split():
            out[int(s, 16)] = r['reason']
    return out


def status(start, end, found, reasons):
    rows = [x for x in found.get(start, []) if x[2] is None or x[2] == end]
    if not rows:
        return 'open', '-', reasons.get(start, 'no-record')
    best = min(rows, key=lambda x: (RANK.get(x[0], 9), x[1]))
    return best[0], best[1], '-'


def table(ws):
    found, reasons = sources(), open_reasons()
    buf = io.StringIO()
    wr = csv.writer(buf, delimiter='\t', lineterminator='\n')
    wr.writerow(['start', 'end', 'bytes', 'id', 'status', 'source', 'open_reason'])
    rows = []
    for s in sorted(ws):
        e, wid = ws[s][0], ws[s][1]
        st, src, why = status(s, e, found, reasons)
        rows.append((s, e, st, src, why))
        wr.writerow([hex(s), hex(e), e - s, wid, st, src, why])
    return buf.getvalue(), rows


def summary(rows):
    out = {'windows': len(rows), 'bytes': sum(e - s for s, e, *_ in rows), 'by_status': {}, 'by_source': {},
           'open_by_reason': {}}
    for key, idx in (('by_status', 2), ('by_source', 3)):
        c, b = Counter(), Counter()
        for r in rows:
            c[r[idx]] += 1
            b[r[idx]] += r[1] - r[0]
        out[key] = {k: [c[k], b[k]] for k in sorted(c)}
    c, b = Counter(), Counter()
    for r in rows:
        if r[2] == 'open':
            c[r[4]] += 1
            b[r[4]] += r[1] - r[0]
    out['open_by_reason'] = {k: [c[k], b[k]] for k in sorted(c)}
    return out


def committed():
    ws = {}
    for r in csv.DictReader(open(PACKET / 'ledger.tsv'), delimiter='\t'):
        ws[int(r['start'], 16)] = (int(r['end'], 16), r['id'], '')
    return ws


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--refresh', action='store_true')
    args = ap.parse_args()
    if args.refresh:
        tsv, rows = table(windows())
        (PACKET / 'ledger.tsv').write_text(tsv)
        (PACKET / 'summary.json').write_text(json.dumps(summary(rows), indent=1, sort_keys=True) + '\n')
    ws = committed()
    tsv, rows = table(ws)
    if tsv != (PACKET / 'ledger.tsv').read_text():
        raise SystemExit('ledger.tsv differs from a fresh derivation')
    if json.loads((PACKET / 'summary.json').read_text()) != summary(rows):
        raise SystemExit('summary.json differs from ledger.tsv')
    s = summary(rows)
    print('windows', s['windows'], 'bytes', s['bytes'])
    for k, (n, b) in s['by_status'].items():
        print('status', k, n, 'bytes', b)
    for k, (n, b) in s['by_source'].items():
        print('source', k, n, 'bytes', b)
    for k, (n, b) in s['open_by_reason'].items():
        print('open', k, n, 'bytes', b)
    live = windows()
    print('registry drift since ledger: added', len(set(live) - set(ws)), 'removed', len(set(ws) - set(live)))
    print('ledger.py: OK')


if __name__ == '__main__':
    main()
