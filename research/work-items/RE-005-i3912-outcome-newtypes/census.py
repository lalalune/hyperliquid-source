"""RE-005 #3912. Borrowed fallible SideMap and namedOutcomes."""
import argparse
import json
from pathlib import Path
import runpy

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BASE = ROOT/'research/work-items'
F = runpy.run_path(str(BASE/'RE-005-outcome-fallible-50c0580/census.py'))
N = F['N']
R, frame = N['R'], N['frame']
from byte_progress import compare, digest, require
from vaults_registry_i3925 import load, upsert_windows

SIDE, NAMED, PAIR = 0x52f3ba0, 0x52f46c0, 0x50bc720
LABELS = ['SideMap', 'namedOutcomes']
FIELDS = [0x57ceba0, PAIR, 0x64df480, PAIR, 0x5306e90, 0x9205d5, PAIR, 0x57cf5d0,
          0x57cf5d0, 0x5963a10, 0x64df4a0, 0x64a46c8, 0x64df520, 0x64df498,
          0x64df4a0, 0x63f0a50]
ROLES = {0x57ceba0: 'write_array_len', PAIR: 'Pair$GT$9serialize',
         0x5306e90: 'SerializeSeq$GT$3end', 0x57cf5d0: 'write_str', 0x57cf860: 'write_str',
         0x5963a10: 'do_reserve_and_handle', 0x63f0a50: '_Unwind_Resume'}


def named(folder, im, rel):
    fs = N['extract'](folder)
    _, control, links = fs[N['parent'](fs)]
    # Follow the parent field reference instead of choosing a symbol by size.
    assert len(control) == 551
    assert [bytes.fromhex(v) for _, (k, v) in links if k == 'bytes'][-2:] == [
        b'namedOutcomes', b'UnvalidatedCollection']
    name, = [v for _, (k, v) in links if k == 'symbol' and 'serialize_newtype_struct' in v]
    path, code, refs = fs[name]
    masks = [m for m, _ in refs]
    assert len(code) == len(im.body(NAMED)) == 1023
    stats = compare(code, im.body(NAMED), masks)
    assert stats['relocation_qualified']
    names, edges = {}, []
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        raw = N['operands'](obj, name)
        for (m, (kind, value)), (orig, sym), dest in zip(refs, raw, FIELDS, strict=True):
            off = m['offset']
            rk = 9 if dest in N['SLOTS'] else 2 if dest in (0x9205d5, N['LOCATION']) else 4
            assert m == orig == dict(offset=off, width=4, kind=rk, addend=-4)
            assert code[off:off+4] == bytes(4) and im.operand(NAMED, off) == dest
            edge = dict(offset=off, destination=dest)
            edges.append(edge)
            if dest == N['LOCATION']:
                assert kind == 'data'
                edge.update(N['location'](obj, sym, im, rel))
                continue
            if dest == 0x9205d5:
                assert kind == 'bytes' and bytes.fromhex(value) == im.at(dest, 14) == b'expected tuple'
                edge['literal'] = 'expected tuple'
                continue
            assert kind == 'symbol' and names.setdefault(dest, value) == value
            edge['symbol'] = value
            if rk == 9:
                target, role = N['SLOTS'][dest]
                assert role in value and rel[dest] == target and code[off-2:off] == b'\xff\x15'
                edge['pointee'] = target
                if dest not in (N['PANIC'], N['ERROR']):
                    continue
            else:
                assert ROLES[dest] in value and code[off-1] == 0xe8
                if dest == N['RESUME']:
                    continue
                target = dest
            _, helper, fields = fs[value]
            actual = im.body(target)
            ok = len(helper) == len(actual) and compare(
                helper, actual, [m for m, _ in fields])['relocation_qualified']
            edge.update(local_size=len(helper), target_size=len(actual), local_sha256=digest(helper),
                        target_sha256=digest(actual), qualified=ok)
    pair_obj, pair, calls = fs[names[PAIR]]
    with pair_obj.open('rb') as stream:
        assert [m for m, _ in N['operands'](ELFFile(stream), names[PAIR])] == [m for m, _ in calls]
    assert compare(pair, im.body(PAIR), [m for m, _ in calls])['relocation_qualified']
    pair_edges = []
    for (m, (kind, sym)), dest in zip(calls, [0x57ceba0, 0x57cf860, 0x57cf860], strict=True):
        off = m['offset']
        assert m == dict(offset=off, width=4, kind=4, addend=-4)
        assert pair[off-1:off+4] == b'\xe8'+bytes(4) and im.operand(PAIR, off) == dest
        assert kind == 'symbol' and ROLES[dest] in sym and names.setdefault(dest, sym) == sym
        pair_edges.append(dict(offset=off, destination=dest, symbol=sym, local_size=len(fs[sym][1]),
                               target_size=len(im.body(dest))))
    return dict(start=NAMED, end=im.ends[NAMED], symbol=name, source_body_sha256=digest(code),
                target_body_sha256=digest(im.body(NAMED)), comparison=stats, edges=edges,
                relocations=masks, pair_edges=pair_edges), fs


def measure(root, im, rel):
    parents, _, _ = F['measure'](root/'group/first', im)
    children, _, fs = F['measure'](root/'group/children', im, True)
    side, = [r for r in children if r['start'] == SIDE]
    assert side['end'] == SIDE+463
    vector, vf = named(root/'named', im, rel)
    rows = [side, vector]
    bodies = b''
    for row, objects in zip(rows, [fs, vf], strict=True):
        a = row['start']
        sites = [(parent['start'], parent['start']+e['offset']-1, e['local_size'])
                 for parent in parents for e in parent['edges'] if e['destination'] == a]
        assert sites == ([(0x50c0580, 0x50c0763, 264), (0x50c1ef0, 0x50c20ae, 264)]
                         if a == SIDE else [(0x50cb080, 0x50cb259, 1120)])
        row['parent_controls'] = sites
        row['source_offset'] = len(bodies)
        bodies += objects[row['symbol']][1]
    assert im.at(0x50ca8d2, 1) == b'\xe8' and im.operand(0x50ca8d2, 1) == SIDE
    return dict(target_sha256=R.SHA, records=rows), bodies, [fs, vf]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=2, type=Path)
    parser.add_argument('--record', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(__debug__ and len({d.resolve() for d in args.builds}) == 2, 'distinct builds')
    im, rel = R.Image(R.NODE.read_bytes()), N['dynamic']()
    print('Linux x86-64 node #115', R.SHA)
    doc, code, objects = measure(args.builds[0], im, rel)
    assert (doc, code) == measure(args.builds[1], im, rel)[:2]
    for row, fs in zip(doc['records'], objects, strict=True):
        a, name = row['start'], row['symbol']
        path, data, _ = fs[name]
        c = row['comparison']
        print(hex(a), hex(row['end']), c['raw_equal_bytes'], 'raw',
              c['non_relocation_bytes'], 'fixed', len(row['edges']), 'fields')
        for _, site, size in row['parent_controls']:
            print(hex(site), im.at(site, 5).hex(), 'control', size)
        for e in row['edges']:
            print(e['offset'], hex(e['destination']), e.get('local_size', ''), e.get('target_size', ''),
                  'fixed' if e.get('qualified') else 'different' if 'qualified' in e else 'checked')
        if a == SIDE:
            F['mutations'](im, row, data)
        else:
            for i, dest in enumerate(FIELDS):
                assert dest == row['edges'][i]['destination']
            # Reuse the field-aware mutation check with this explicit operand list.
            F['FIELDS'][NAMED] = FIELDS
            F['mutations'](im, row, data)
            frame.unwind(im, fs[row['edges'][1]['symbol']][0], row['edges'][1]['symbol'], PAIR)
        frame.unwind(im, path, name, a)
    print('Both builds agree. Both extent changes and all', len(code), 'single-byte changes rejected.')
    body, proof = HERE/'bodies.bin', HERE/'census.json'
    for path, data in [(body, code), (proof, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.record:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(path.name, digest(data))
    if args.record:
        return
    pins = {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in (body, proof)}
    evidence = str(proof.relative_to(ROOT))
    windows = []
    registry = load()
    for i, row in enumerate(doc['records']):
        a, b = row['start'], row['end']
        w = dict(id=f'node115-aw-fallible-child-{a:x}', component='action-wire', dependency='vendored-crates', target='node115',
                 start=a, end=b, label='Fallible MessagePack '+LABELS[i]+' newtype under OutcomeDeployOperation',
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, rmp-serde 1.3.0 with rmp 0.8.14',
                 boundary_basis='Complete FDE and STT_FUNC, CFI and LSDA check',
                 evidence=evidence, source=dict(path=str(body.relative_to(ROOT)), encoding='binary',
                 offset=row['source_offset'], body_sha256=row['source_body_sha256']),
                 relocations=dict(path=evidence, pointer=['records', i, 'relocations']))
        hits = [r for r in registry['windows'] if r['target'] == 'node115' and r['start'] < b and r['end'] > a]
        require(hits == [w] or (args.register and not hits), 'occupied')
        windows.append(w)
    if args.register:
        upsert_windows(windows, shard='research/byte-windows/fp-action-wire.json', evidence=pins)
    else:
        require(pins.items() <= registry['evidence_sha256'].items(), 'pins')


if __name__ == '__main__':
    main()
