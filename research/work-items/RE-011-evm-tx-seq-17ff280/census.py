"""RE-011 #3918. Full copied-byte transaction readers, Linux node 115."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = 'node115-evm-tx-byte-seq-'
prior = runpy.run_path(str(HERE.parent / 'RE-008-staking-byte-sequences/census.py'))
state, sha = prior['state'], prior['sha']
# Entry, containing caller, call instruction, record, arity.
CASES = [
    (0x17fdfb0, 0x19db850, 0x19dc8d3, 'TxLegacyWire', 7),
    (0x17fe840, 0x1b80670, 0x1b81991, 'TxEip1559Wire', 9),
    (0x17fedb0, 0x1939560, 0x193a785, 'TxEip2930Wire', 8),
    (0x17ff280, 0x1b11530, 0x1b12bca, 'TxEip4844Wire', 11),
    (0x17ffb10, 0x1bf4160, 0x1bf5753, 'TxEip7702Wire', 10),
    (0x1809610, 0x1a7f5d0, 0x1a80604, 'SignedAuthorizationWire', 6),
]
DIRECT = {0x233f0b0, 0x2647b60, 0x26e5f50, 0x17fbb40, 0x23406b0, 0x189f540,
          0x2340090, 0x2649540, 0x2340600, 0x233edf0, 0x233ead0}


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    src, ev = prefix + '/bodies.bin', prefix + '/census.json'
    windows = []
    for n, r in enumerate(records):
        a = r['start']
        windows.append(dict(
            id=WINDOW_PREFIX + f'{a:x}', target='node115', component='evm',
            label=f"evm {r['name']}::visit_seq over copied bytes ({a:#x})",
            start=a, end=r['end'], target_body_sha256=r['target_sha'],
            source=dict(path=src, encoding='binary', offset=r['source_offset'],
                        length=r['end'] - a, body_sha256=r['source_body_sha256']),
            source_kind='first-party clean-room rebuild', evidence=ev,
            boundary_basis='Complete node 115 FDE, direct call and equal-length post-ThinLTO STT_FUNC',
            relocations=dict(path=ev, pointer=['records', n, 'relocations'])))
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


def helper(t, a, f):
    sym, b, fields, _, _ = f
    target = t.read(a, t.fde[a] - a)
    masks = []
    for x, kind, s, add in fields:
        assert kind in (2, 4, 9) and add == -4 and b[x:x+4] == bytes(4)
        masks.append(dict(offset=x, kind=kind, symbol=s.name))
    same = prior['matches'](b, target, masks)
    print(f'helper {a:#x} built={len(b)} target={len(target)} outside_equal={same}')
    return dict(symbol=sym, compiled=b.hex(), target_sha=sha(target), length=len(target),
                fields=masks, outside_equal=same)


def controls(t, data, row):
    # The byte mask alone accepts a changed call. Require the saved destination too.
    x, _, dest, _, _ = next(r for r in row['references'] if r[1] == 'callee')
    start = row['start']
    target = bytearray(t.read(start, len(data)))
    assert target[x-1] == 0xe8
    target[x] ^= 1
    assert prior['matches'](data, target, row['relocations'])
    changed = start + x + 4 + int.from_bytes(target[x:x+4], 'little', signed=True)
    assert changed != int(dest, 16) and changed not in DIRECT


def compare(folder):
    t = state.Target()
    objects = [state.Obj(p) for p in sorted(folder.glob(
        'alt_evm_decode_bin-*.alt_evm_decode-*.rcgu.o.rcgu.o'))]
    funcs = [f for o in objects for f in o.funcs]
    constants = {s.name: (o, s) for o in objects for s in o.st.iter_symbols()
                 if s.name and isinstance(s['st_shndx'], int) and s['st_info']['type'] == 'STT_OBJECT'}
    bodies, rows, calls = bytearray(), [], {}
    for case in CASES:
        a, _, _, name, _ = case
        (o, f), = [(o, f) for o in objects for f in o.funcs
                   if len(f[1]) == t.fde[a] - a and all(x in f[0] for x in
                   (name, 'visit_seq', 'SeqDeserializer', 'Copied', 'rmp_serde'))]
        assert f[4] == 0 and o.bytes(f[3]) == f[1]
        row = prior['compare'](t, case, o, f, DIRECT)
        controls(t, f[1], row)
        row.update(source_offset=len(bodies),
                   raw_unequal=[i for i, (u, v) in enumerate(zip(f[1], t.read(a, len(f[1])))) if u != v])
        rows.append(row)
        bodies.extend(f[1])
        for x, kind, dest, got, label in row['references']:
            d = int(dest, 16)
            if kind == 'callee':
                assert calls.setdefault(d, label) == label
            elif kind == 'got':
                assert (d, int(got, 16), label) in {
                    (0x64df4a0, 0x635de30, '_rjem_sdallocx'),
                    (0x64df520, 0x1681da0, '_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow')}
            elif kind in ('location', 'vtable'):
                obj, s = constants[label]
                j = s['st_shndx']
                offset = 0 if kind == 'location' else 24
                assert obj.bytes(j) == t.read(d, s['st_size'])
                (off, (r, ref, add)), = obj.relocs[j].items()
                assert (off, r, add) == (offset, 1, 0)
                if kind == 'location':
                    assert obj.bytes(ref['st_shndx'])[:64] == t.read(t.rel[d], 64)
                else:
                    assert ref.name.endswith('8Expected3fmt')
    assert set(calls) == DIRECT and len(set(calls.values())) == len(calls)
    helpers = {}
    for a, label in sorted(calls.items()):
        f, = [f for f in funcs if f[0] == label.removeprefix('.text.')]
        helpers[hex(a)] = helper(t, a, f)
    print('raw', sum(r['raw_equal'] for r in rows), '/', len(bodies),
          'fields', sum(len(r['relocations']) for r in rows))
    print('PASS truncation, shifted start, opcode flip, every omitted mask and changed callee')
    doc = dict(target_sha256=state.SHA, records=rows, helpers=helpers)
    return bodies, (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    bodies, report = compare(args.deps)
    for file, content in [('bodies.bin', bodies), ('census.json', report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
