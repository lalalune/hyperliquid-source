"""Rule (h) audit of the RE-001-node115-foundation-fde-twins records (all three twin modes).

A twin may reuse the canonical source body only when every relocation-masked site resolves to the
same destination in twin and canonical (same callees, .rodata literals, GOT / .data.rel.ro slots).
For every record of one records file this script recomputes both destinations of every PC-relative
relocation field from the authenticated node #115 bytes, checks them against the recorded
relocation_destinations, and classifies the record as same / differ.

    python3 research/work-items/RE-001-node115-foundation-fde-twins/rule_h_twins.py MODE [--snapshot PATH] [--out JSON] [--allow-differ]

MODE is component, dependency or foundation. Without --allow-differ it asserts that no record with a
differing destination is recorded and that every recorded twin is registered. --snapshot PATH reads
records from PATH (a frozen pre-retirement copy) instead and prints the retired set. Static only.
"""
import hashlib, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress

HERE = Path(__file__).resolve().parent
FILES = dict(component='windows-component.json', dependency='windows-dependency.json', foundation='windows.json')
TEXT_DELTA = 0x1000
PC_RELATIVE = (2, 4, 9, 41, 42)
BIN = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
if not (hashlib.sha256(BIN).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()


def resolved(start, offset, addend):
    disp = struct.unpack_from('<i', BIN, start + offset - TEXT_DELTA)[0]
    return start + offset + disp - addend


def audit(records):
    rows = []
    for r in records:
        rels, dests = r['relocations'], r['relocation_destinations']
        if not (len(rels) == len(dests)):
            raise AssertionError(r['id'])
        diff = []
        for x, d in zip(rels, dests):
            kind = x.get('kind', x.get('type'))
            if not (kind in PC_RELATIVE and kind == d['kind']):
                raise AssertionError((r['id'], x))
            a = resolved(r['start'], x['offset'], x['addend'])
            b = resolved(r['canonical_start'], x['offset'], x['addend'])
            if not ((hex(a), hex(b)) == (d['va'], d['canonical_va'])):
                raise AssertionError((r['id'], x['offset']))
            if not ((a == b) == d['same_destination']):
                raise AssertionError(r['id'])
            if a != b:
                diff.append('+%d:%s:%s/%s' % (x['offset'], d['section'], hex(a), hex(b)))
        rows.append(dict(id=r['id'], start=hex(r['start']), bytes=r['end'] - r['start'], canonical=r['canonical'],
                         raw_equal_bytes=r['comparison']['raw_equal_bytes'], sites=len(rels), differing_sites=diff))
    return rows


def main():
    mode = sys.argv[1]
    snap = sys.argv[sys.argv.index('--snapshot') + 1] if '--snapshot' in sys.argv else None
    path = Path(snap) if snap else HERE / FILES[mode]
    rows = audit(json.loads(path.read_text())['records'])
    windows = byte_progress.load_registry(str(ROOT))['windows']
    comp = dict((w['id'], w['component']) for w in windows)
    same = [r for r in rows if not r['differing_sites']]
    differ = [r for r in rows if r['differing_sites']]
    by = {}
    for r in differ:
        c = comp.get(r['canonical'], '?')
        n, b = by.get(c, (0, 0)); by[c] = (n + 1, b + r['bytes'])
    for r in differ:
        print('DIFFER %s %d B canonical %s %s' % (r['id'], r['bytes'], r['canonical'], ' '.join(r['differing_sites'][:4])))
    summ = dict(mode=mode, records=len(rows), same=len(same), same_bytes=sum(r['bytes'] for r in same),
                differ=len(differ), differ_bytes=sum(r['bytes'] for r in differ),
                differ_sites=sum(len(r['differing_sites']) for r in differ), sites=sum(r['sites'] for r in rows),
                differ_by_canonical_component=dict(sorted(by.items())))
    print('summary', json.dumps(summ, sort_keys=True))
    if '--out' in sys.argv:
        Path(sys.argv[sys.argv.index('--out') + 1]).write_text(json.dumps(dict(summary=summ, retired=differ), indent=1, sort_keys=True) + '\n')
    if '--allow-differ' in sys.argv:
        return
    if not (not differ):
        raise AssertionError(('twins with differing destinations are still recorded', [r['id'] for r in differ][:10]))
    ids = set(w['id'] for w in windows)
    if not (all(r['id'] in ids for r in same)):
        raise AssertionError('recorded twin not registered')
    print('every recorded %s twin resolves every masked site to the canonical destination' % mode)


if __name__ == '__main__':
    main()
