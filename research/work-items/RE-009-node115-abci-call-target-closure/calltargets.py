"""Call targets of the counted abci functions in node #115 and whether each target is compared (issue #3923).

The captured binary is read as data and never run. Functions and their direct calls, tail jumps and RIP-relative
address references come from RE-001-node115-function-owners decode.load(). The counted set is the abci
inventory (RE-009-node115-abci-function-inventory/inventory.tsv, sets A, B, C and M). The inventory is rerun more
often than this table, so the file that was decoded is kept beside the table.

A target is any function start (an .eh_frame FDE start) that a counted function calls, jumps to, or loads the
address of (lea), other than itself. Each distinct target is classified:
  counted        the target is itself a counted inventory row (its gap is the inventory's gap)
  registered     a node115 window starts at the target (any component); the component and dependency are reported
  unregistered   no window; the RE-001 owners.tsv.gz owner, class and rule are reported
Usage: python3 calltargets.py [--inventory FILE] [--out DIR]
Reads FILE (default: the abci inventory as it is now) and writes targets.tsv, summary.json and inventory.tsv, a copy of
FILE, under current/ or DIR.
"""
import collections, csv, gzip, hashlib, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
OWN = ROOT / 'research/work-items/RE-001-node115-function-owners'
INVENTORY = ROOT / 'research/work-items/RE-009-node115-abci-function-inventory/inventory.tsv'
sys.path.insert(0, str(OWN))
import decode  # noqa: E402


def registry():
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    windows = list(index['windows'])
    for shard in index['shards']:
        windows += json.loads((ROOT / shard).read_text())['windows']
    return {w['start']: w for w in windows if w['target'] == 'node115'}


def option(name, default):
    return Path(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default


def main():
    out = option('--out', PACKET / 'current')
    out.mkdir(parents=True, exist_ok=True)
    inventory = option('--inventory', INVENTORY).read_bytes()
    fs = {f[0]: f for f in decode.load()}
    inv = {int(r['start_va'], 16): r for r in csv.DictReader(inventory.decode().splitlines(), delimiter='\t')}
    counted = {a for a, r in inv.items() if r['set'] in ('A', 'B', 'C', 'M')}
    reg = registry()
    rows = gzip.open(OWN / 'owners.tsv.gz', 'rt').read().splitlines()
    head = rows[0].split('\t')
    own = {int(r.split('\t')[0], 16): dict(zip(head, r.split('\t'))) for r in rows[1:]}
    callers = collections.defaultdict(set)
    how = collections.defaultdict(set)
    for a in sorted(counted):
        f = fs[a]
        for _, is_call, to in f[4]:
            if to in fs and to != a:
                callers[to].add(a)
                how[to].add('call' if is_call else 'jmp')
        for _, kind, to in f[5]:
            if kind == 'lea' and to in fs and to != a:
                callers[to].add(a)
                how[to].add('lea')
    out_rows = []
    for t in sorted(callers):
        f = fs[t]
        size = f[1] - f[0]
        w = reg.get(t)
        o = own.get(t, {})
        if t in counted:
            cls, comp = 'counted', 'inventory ' + inv[t]['set']
        elif w:
            cls, comp = 'registered', w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')
        else:
            cls, comp = 'unregistered', ''
        out_rows.append({'target_va': hex(t), 'size': size, 'class': cls, 'component': comp,
                         'window_id': w['id'] if w else '', 'how': ','.join(sorted(how[t])),
                         'counted_callers': len(callers[t]), 'compared_callers': len([c for c in callers[t] if c in reg]), 'inventory_set': inv[t]['set'] if t in inv else '',
                         'owners_owner': o.get('owner', ''), 'owners_class': o.get('class', ''),
                         'owners_rule': o.get('rule', '')})
    (out / 'inventory.tsv').write_bytes(inventory)
    cols = list(out_rows[0])
    with (out / 'targets.tsv').open('w', newline='') as fh:
        wr = csv.DictWriter(fh, cols, delimiter='\t', lineterminator='\n')
        wr.writeheader()
        wr.writerows(out_rows)
    by_class = collections.defaultdict(lambda: [0, 0])
    by_comp = collections.defaultdict(lambda: [0, 0])
    by_owner = collections.defaultdict(lambda: [0, 0])
    by_inv = collections.defaultdict(lambda: [0, 0])
    for r in out_rows:
        by_class[r['class']][0] += 1
        by_class[r['class']][1] += r['size']
        if r['class'] == 'registered':
            by_comp[r['component']][0] += 1
            by_comp[r['component']][1] += r['size']
        if r['class'] == 'unregistered':
            k = r['owners_owner'] + ' (' + r['owners_class'] + ')'
            by_owner[k][0] += 1
            by_owner[k][1] += r['size']
            by_inv[r['inventory_set'] or 'not listed'][0] += 1
            by_inv[r['inventory_set'] or 'not listed'][1] += r['size']
    unreg = [r for r in out_rows if r['class'] == 'unregistered']
    hit = [r for r in unreg if r['compared_callers']]
    summary = {'target_sha256': decode.SHA,
               'inventory_sha256': hashlib.sha256(inventory).hexdigest(),
               'counted_functions': len(counted),
               'distinct_targets': len(out_rows),
               'by_class': {k: {'targets': v[0], 'bytes': v[1]} for k, v in sorted(by_class.items())},
               'registered_by_component': {k: {'targets': v[0], 'bytes': v[1]} for k, v in sorted(by_comp.items())},
               'unregistered_by_owner': {k: {'targets': v[0], 'bytes': v[1]}
                                         for k, v in sorted(by_owner.items(), key=lambda kv: -kv[1][1])},
               'unregistered_by_inventory_set': {k: {'targets': v[0], 'bytes': v[1]} for k, v in sorted(by_inv.items())},
               'unregistered_called_from_a_compared_window': {'targets': len(hit), 'bytes': sum(r['size'] for r in hit)},
               'unregistered_largest': [[r['target_va'], r['size'], r['owners_owner']]
                                        for r in sorted(unreg, key=lambda r: -r['size'])[:15]]}
    (out / 'summary.json').write_text(json.dumps(summary, indent=1, sort_keys=True) + '\n')
    print(json.dumps({k: summary[k] for k in ('counted_functions', 'distinct_targets', 'by_class', 'unregistered_by_inventory_set', 'unregistered_called_from_a_compared_window')}, sort_keys=True))


if __name__ == '__main__':
    main()
