"""RE-002 #11364 / #3925: unwind records of the last vaults functions without an `equal` unwind verdict.

With the ledgers that tools/unwind_registry.py imports, 228 of the 235 functions of the vaults function inventory
(RE-001-i3925-vaults-function-inventory) had an `equal` verdict. 4 of the other 7 differed only in padding, 3 had no verdict.
build.sh rebuilds the harnesses that reproduce the code of these 7 functions; this script binds the objects after ThinLTO to
#115 with the relocation-qualified binding of RE-002-node115-unwind-comparison/compare.py and compares .eh_frame record
and LSDA.

  verify.py                recheck results.tsv / records.jsonl against #115 (offline, no compiler) + controls
  verify.py --objects OUT  bind the objects of `build.sh OUT` and require the committed files
  verify.py --objects OUT --write   rewrite results.tsv, records.jsonl, summary.json

The captured #115 binary is parsed statically, never executed. Compiled binaries are never run.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CMP = ROOT / 'research/work-items/RE-002-node115-unwind-comparison/compare.py'
spec = importlib.util.spec_from_file_location('unwind_comparison_compare', CMP)
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)
unwind = compare.unwind
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

# window -> (packet that owns the code, build of build.sh, text the bound symbol must contain, verdict before this packet)
V = 'RE-001-i3925-vaults-'
WINDOWS = {
    0x274bfc0: ('RE-001-node115-l1-subaccount-writers', 'subaccount-writers', 'SubAccount', '-'),
    0x274c270: ('RE-001-node115-l1-subaccount-writers', 'subaccount-writers', 'SubAccount', '-'),
    0x3dda220: ('RE-010-i3925-vaults-snapshot-collector', 'snapshot-tail', 'gather', '-'),
    0x44aad40: ('RE-007-node115-vaults-identity-batch-1', 'batch-1-tail', 'equity', 'padding'),
    0x44abfb0: ('RE-007-node115-vaults-identity-batch-5', 'batch-5-tail', 'max_withdrawable', 'padding'),
    0x44acdc0: ('RE-007-node115-vaults-identity-batch-1', 'batch-1-tail', 'lockup_until', 'padding'),
    0x44ae810: (V + 'deposit-core-match', 'deposit-core-tail', 'deposit', 'padding'),
}
HEADER = 'start\tpacket\tprior\tresult\trecord\tseen\tliteral\tbuild\tsymbol'
HEX = ('cfa', 'cie', 'lsda')  # byte fields; 'personality' is a symbol name, 'types' a list


def enc(frame):
    return {f: (frame[f].hex() if isinstance(frame[f], bytes) else frame[f]) for f in unwind.FIELDS}


def dec(rec):
    out = {}
    for f in unwind.FIELDS:
        v = rec[f]
        assert f not in HEX or v is None or isinstance(v, str), 'hex field must be a string'
        out[f] = bytes.fromhex(v) if f in HEX and isinstance(v, str) else v
    if isinstance(out['types'], list):
        out['types'] = tuple(out['types'])  # the reader keeps the type table as a tuple; JSON gives a list
    return out


def objects(folder):
    """ELF objects after ThinLTO below one build's output folder, in name order."""
    paths = sorted(p for p in folder.rglob('*.o') if 'no-opt' not in p.name and 'release/build/' not in p.as_posix())
    blobs = [b for b in (p.read_bytes() for p in paths) if b[:4] == bytes([0x7f]) + b'ELF']
    unwind.require(len(blobs) > 0, f'{folder}: no ELF objects')
    return blobs


def bind(target, out):
    """results.tsv, records.jsonl and summary.json as text, from the builds below OUT."""
    rows, records, builds, bound = [HEADER], [], {}, {}
    with tempfile.TemporaryDirectory() as td:
        for name in dict.fromkeys(w[1] for w in WINDOWS.values()):
            folder = out / name / 'out'
            blobs = objects(folder)
            ledger = compare.Ledger(target, Path(td) / f'{name}.pickle')
            info = ledger.add_objects(name, blobs)
            builds[name] = dict(objects=len(blobs), functions=info['functions'])
            frames = {}
            for blob in blobs:
                obj = unwind.Object(blob)
                for names, shndx, offset, size in obj.functions():
                    frames[names[0]] = (obj.frame(shndx, offset), size)
            bound[name] = (ledger, frames)
    for start, (owner, name, want, prior) in sorted(WINDOWS.items()):
        ledger, frames = bound[name]
        row = ledger.rows.get(start)
        unwind.require(row is not None and len(row) == 1, f'{start:x}: not bound to one compiled record')
        ident, (why, _, symbol, literal) = next(iter(row.items()))
        unwind.require(want in symbol, f'{start:x}: bound to {symbol}')
        frame, size = frames[symbol]
        unwind.require(size == target.fdes[start]['end'] - start, f'{start:x}: size')
        rows.append('\t'.join([f'{start:x}', owner, prior, why, ident, str(len(row)), str(literal), name, symbol]))
        records.append(dict(start=f'{start:x}', result=why, record=ident, symbol=symbol, size=size,
                            literal=literal, compiled=enc(frame)))
    summary = dict(builds=builds, totals=totals(target, rows[1:]))
    return {'results.tsv': '\n'.join(rows) + '\n',
            'records.jsonl': ''.join(json.dumps(r, sort_keys=True) + '\n' for r in records),
            'summary.json': json.dumps(summary, indent=1, sort_keys=True) + '\n'}


def totals(target, rows):
    out = {}
    for line in rows:
        start, result = int(line.split('\t')[0], 16), line.split('\t')[3]
        fde, lsda = compare.record_bytes(target, start)
        t = out.setdefault(result, dict(windows=0, fde_bytes=0, lsda_bytes=0))
        t['windows'] += 1
        t['fde_bytes'] += fde
        t['lsda_bytes'] += lsda
    return out


def load():
    return ((HERE / 'results.tsv').read_text().splitlines(),
            [json.loads(l) for l in (HERE / 'records.jsonl').read_text().splitlines() if l.strip()])


def check(target, rows, records):
    """Recheck every row: registered to vaults, FDE extent, compiled record == #115 record."""
    unwind.require(rows[0] == HEADER, 'header')
    reg = {}
    for w in REGISTRY:
        if w.get('target') == 'node115' and w['component'] == 'vaults':
            reg.setdefault(w['start'], set()).add(w['end'])
    kept = {r['start']: r for r in records}
    seen = set()
    for line in rows[1:]:
        start, packet, prior, result, ident, nseen, literal, name, symbol = line.split('\t')
        va = int(start, 16)
        unwind.require(va in WINDOWS and va not in seen, f'{start}: unexpected or duplicate row')
        seen.add(va)
        unwind.require(target.fdes[va]['end'] in reg.get(va, ()), f'{start}: not a registered vaults FDE window')
        unwind.require((packet, name, prior) == tuple(WINDOWS[va][i] for i in (0, 1, 3)), f'{start}: owner, build or prior')
        rec = kept[start]
        compiled = dec(rec['compiled'])
        unwind.require(compare.digest(compiled) == ident == rec['record'], f'{start}: compiled digest')
        frame = target.frame(va)
        unwind.require(unwind.cause(compiled, frame) == result == 'equal', f'{start}: verdict {result}')
        unwind.require(compare.digest(frame) == ident, f'{start}: target digest')
    unwind.require(seen == set(WINDOWS), 'missing rows')
    saved = json.loads((HERE / 'summary.json').read_text())['totals']
    unwind.require(totals(target, rows[1:]) == saved, 'totals mismatch')
    return len(rows) - 1, saved


def controls(target):
    rows, records = load()

    def edit(i, change):
        p = rows[1].split('\t')
        p[i] = change(p[i])
        return [rows[0], '\t'.join(p), *rows[2:]]

    def record(change):
        out = json.loads(json.dumps(records))
        change(next(r for r in out if r['compiled']['lsda'])['compiled'])
        return out

    def flip(field):
        def change(c):
            b = bytearray.fromhex(c[field])
            b[1] ^= 1
            c[field] = b.hex()
        return change

    cases = [('row digest altered', edit(4, lambda d: ('0' if d[0] != '0' else '1') + d[1:]), records),
             ('compiled CFA program byte flipped', rows, record(flip('cfa'))),
             ('compiled LSDA byte flipped', rows, record(flip('lsda'))),
             ('compiled range off by one', rows, record(lambda c: c.update(range=c['range'] + 1))),
             ('row moved to a neighbouring start', edit(0, lambda s: f'{int(s, 16) + 0x10:x}'), records),
             ('verdict changed to padding', edit(3, lambda _: 'padding'), records),
             ('one row dropped', rows[:-1], records),
             ('duplicate row', rows + [rows[1]], records)]
    for name, r, rec in cases:
        try:
            check(target, r, rec)
        except (ValueError, KeyError, SystemExit):
            print(f'CONTROL {name}: rejected')
            continue
        unwind.require(False, f'control accepted: {name}')


REGISTRY = byte_progress.load_registry(ROOT)['windows']


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--objects', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.objects:
        for name, text in bind(target, args.objects).items():
            if args.write:
                (HERE / name).write_text(text)
            unwind.require((HERE / name).read_text() == text, f'{name} differs from the builds')
        print('OBJECTS PASS: results.tsv, records.jsonl and summary.json follow from the builds')
    n, saved = check(target, *load())
    print(f'CHECK PASS: {n} rows recheck against #115:', json.dumps(saved, sort_keys=True))
    controls(target)
    print('CONTROLS PASS')


if __name__ == '__main__':
    main()
