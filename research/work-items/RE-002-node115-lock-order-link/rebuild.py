"""Rebuild five lock-order callers using other functions to locate their helper copies."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.with_name('RE-001-node115-lock-order')
RESERVE = HERE.with_name('RE-002-node115-sort-reverse-link')
P = runpy.run_path(str(BASE / 'rebuild.py'))
V = P['PREV']
require, sha, read = P['require'], P['sha'], P['read_va']
COLLECT = (0x153fc80, 0x2343b10, 0x477d230, 0x5b6f7f0)
GUARD = 0x154efa0


def load_objects(path):
    units = [P['NAME']['Object'](obj.read_bytes()) for crate in ('collect', 'edge')
             for obj in sorted((path / '16').glob(f'collect.{crate}.*.rcgu.o'))]
    return [P['find'](units, name) for name in (
        '9from_iter17', 'prepare_resize', '21do_reserve_and_handle', '4edge7observe')]


def copies(image, frames, reserve):
    obj, sym = reserve
    fields = [dict(offset=o, kind=k, width=4, addend=a) for o, k, a, _ in obj.rels(sym[2])]
    body = obj.symbol_bytes(sym)
    earlier = json.loads((RESERVE / 'linked-comparison.json').read_bytes())
    compiled = (RESERVE / 'linked-code.bin').read_bytes()
    locations = set()
    for row in earlier['records']:
        if row['method'] != 'nearest finish_grow':
            continue
        start = int(row['id'].rsplit('-', 1)[1], 16)
        size, off = row['length'], row['offset']
        code = compiled[off:off+size]
        require('21do_reserve_and_handle' in row['source_symbol'] and
                frames[start]['end'] == start+size and sha(code) == row['sha256'] and
                read(image, start, size) == code, 'reserve archive')
        require(V['compare'](body, code, fields)['relocation_qualified'], 'reserve input')
        locations.add(start)
    require(len(locations) == 34, 'reserve candidates')
    return locations


def predict(image, frames, candidates, a):
    """The nearest two other FDEs with decoded calls must agree."""
    close = sorted((k for k in frames if abs(k-a) <= 65536 and k not in (*COLLECT, GUARD)),
                   key=lambda k: (abs(k-a), k))
    observed = []
    for k in close:
        end = frames[k]['end']
        require(end <= a or k >= frames[a]['end'], 'overlapping FDE')
        raw = read(image, k, end-k)
        sites = [(i.address, i.operands[0].imm) for i in P['MD'].disasm(raw, k)
                 if i.mnemonic in ('call', 'jmp') and i.size == 5
                 and i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm in candidates]
        if not sites:
            continue
        observed.append(dict(fde=k, length=len(raw), digest=sha(raw), edges=sites))
        if len(observed) == 2:
            break
    require(len(observed) == 2, 'missing reserve witness')
    selected, = {t for obs in observed for _, t in obs['edges']}
    return selected, observed


def replay(path):
    image = (P['ROOT'] / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == V['DIGEST'], 'node #115')
    frames = {f['start']: f for f in V['fde_extents'](image)[1] if f['section'] == '.text'}
    rel = V['relative_relocations'](image)
    imports = P['LIFE']['dynamic_symbols'](image)
    P['native_edges'](image, frames, rel, imports)
    sections = {s['name']: s for s in V['sections'](image)}
    got, plt = sections['.got'], sections['.plt']

    def slot(value):
        symbols = rel if isinstance(value, int) else imports
        address, = [k for k, v in symbols.items() if v == value and
                    got['address'] <= k < got['address']+got['size']]
        return address

    def plt_for(name):
        start, size = plt['address'], plt['size']
        body = read(image, start, size)
        site, = [start+i for i in range(0, size, 16) if body[i:i+2] == b'\xff\x25' and
                 imports.get(start+i+6+struct.unpack_from('<i', body, i+2)[0]) == name]
        return site

    collector, guard, reserve, observer = load_objects(path)
    helpers = copies(image, frames, reserve)
    targets = {76: slot(0x635de30), 119: slot(P['OBSERVE']), 144: slot(0x6355830),
               178: slot('memcpy'), 287: slot(P['OBSERVE']), 376: slot('memcpy'),
               478: slot(0x141e264), 513: slot(0x635de30), 521: plt_for('_Unwind_Resume')}
    role = {76: 'dealloc', 144: 'malloc', 178: 'memcpy', 376: 'memcpy',
            478: 'capacity', 513: 'dealloc', 521: 'unwind'}
    earlier = (BASE / 'bodies.bin').read_bytes()
    rows, archive = [], bytearray()
    totals = dict(fields=0, before=0, nearest_misses=0)
    for a in sorted((*COLLECT, GUARD)):
        obj, sym = guard if a == GUARD else collector
        source = obj.symbol_bytes(sym)
        require(source in earlier and frames[a]['end'] == a+len(source), 'archived input')
        nearest, observations, predicted = None, [], None
        if a != GUARD:
            predicted, observations = predict(image, frames, helpers, a)
            nearest = min(helpers, key=lambda dst: (abs(dst-a), dst))
        out = bytearray(source)
        fields = []
        for off, kind, add, ref in obj.rels(sym[2]):
            symbol = P['name'](obj, ref)
            require(add == -4 and source[off:off+4] == bytes(4), 'RELA input')
            if off == 335:
                require(kind == 4 and symbol == reserve[1][0], 'reserve symbol')
                dest = predicted
            else:
                dest = targets[off]
                if off in (119, 287):
                    require(kind == 9 and symbol == observer[1][0], 'observer symbol')
                else:
                    P['LIFE']['operand'](image, rel, imports, obj, ref, role[off], dest, kind)
            struct.pack_into('<i', out, off, dest+add-a-off)
            fields.append(dict(offset=off, kind=kind, addend=add, symbol=symbol, target=dest))
        native = read(image, a, len(source))
        require(out == native, 'complete function')
        for field in fields:
            wrong = out.copy()
            off = field['offset']
            struct.pack_into('<i', wrong, off, field['target']+8-4-a-off)
            require(wrong != native, 'shifted reference')
        alternate = out.copy()
        if nearest is not None:
            struct.pack_into('<i', alternate, 335, nearest-a-339)
        mismatches = [i for i, (x, y) in enumerate(zip(alternate, native)) if x != y]
        before = sum(x == y for x, y in zip(source, native))
        rows.append(dict(id=f'node115-lock-order-{a:x}', offset=len(archive), length=len(source),
                         unlinked_sha256=sha(source), sha256=sha(out), fields=fields, before=before,
                         witnesses=observations, nearest=nearest, nearest_sha256=sha(alternate),
                         nearest_differences=mismatches))
        archive.extend(out)
        totals['before'] += before
        totals['fields'] += len(fields)
        totals['nearest_misses'] += bool(mismatches)
    report = dict(target_sha256=sha(image), linked_sha256=sha(archive), totals=totals, records=rows)
    print(len(archive), totals)
    return {'linked-code.bin': bytes(archive), 'linked-comparison.json': (json.dumps(report, indent=1)+'\n').encode()}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('objects', type=Path, help='build directory of the original lock-order replay')
    ap.add_argument('--output', type=Path)
    args = ap.parse_args()
    for name, raw in replay(args.objects).items():
        if args.output:
            (args.output / name).write_bytes(raw)
        else:
            require((HERE / name).read_bytes() == raw, name)
        print(sha(raw), name)
