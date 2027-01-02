"""RE-001 #3906. Compare the unit-key vote tracker builder."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-compact-builders-2da4e70'))
from compact import FIXED, FREE, RESUME, c, check_cie, edge, fde_extents, helper
from compact import imported, linked, resolve, sha, unwind
from builders import PANIC

A = 0x2da38a0
NAME = 'small_map::build::build::<(), alt_state_decode::UniqueKeyState<(), alt_state_decode::CValidator, alt_state_decode::CValidator, ()>>'
SHRINK, DROP, SLOT, SORT = 0x24d0530, 0x2326710, 0x64e8330, 0x3702550
VECTOR, DEQUE = 0x2ded720, 0x2def650
EXPECTED = [SHRINK, DROP, FREE, SLOT, VECTOR, PANIC, FREE, RESUME, DEQUE, RESUME, PANIC]
CALLS = [
    (0x280cc80, 0x280ce15, 0x280cd7f, 0x2650600, 0x280ce80),
    (0x2814ea0, 0x281501a, 0x2814f68, 0x1ba1e80, 0x2815072),
    (0x27e9530, 0x27e9696, 0x27e95cd, 0x1ddc190, 0x27e964b),
    (0x2795c50, 0x2795db1, 0x2795cf1, 0x1db9bd0, 0x2795d6f),
    (0x27b8530, 0x27b86fa, 0x27b8607, 0x1adafa0, 0x27b878c),
]


def paths(t):
    for start, site, reader, element, cleanup in CALLS:
        for call, dst in [(site, A), (reader, element), (cleanup, DROP)]:
            edge(t, start, call, dst)
            print(hex(start), hex(call), 'calls', hex(dst))
    for start, call, dst in [
        (0x1ddc190, 0x1ddc2ac, 0x1e3e7c0), (0x1ddc190, 0x1ddc384, 0x1ec6e20),
        (0x2650600, 0x2650668, 0x18be120), (0x1ba1e80, 0x1ba204e, 0x1adafa0),
        (0x1ba1e80, 0x1ba2073, 0x1ac2c80), (0x27b8530, 0x27b8621, 0x1ac2c80),
        (0x1ddc190, 0x1ddc3e7, 0x247cd40), (0x1ddc190, 0x1ddc428, 0x24fd080),
        (DROP, 0x2326744, 0x247cd40), (DROP, 0x232675a, 0x24fd080),
    ]:
        edge(t, start, call, dst)
        print(hex(start), hex(call), 'calls', hex(dst))
    assert t.read(0x280cca1, 6)[-4:] == struct.pack('<I', (1 << 20)//40)
    assert t.read(A+0x21, 6) == bytes.fromhex('4883fe027345')
    assert t.read(A+0x6c, 6) == bytes.fromhex('4883fe157332')
    assert t.read(A+0x72, 10) == bytes.fromhex('48b80100000000000080')
    assert t.rel[SLOT] == SORT


def units(directory, prefix='map_rows'):
    files = sorted(directory.glob(prefix+'.*.rcgu.o'))
    assert len(files) == 5
    for path in files:
        assert path.with_suffix('.thin-lto-after-pm.bc').stat().st_size
        yield c.Obj(path)


def twins(t, f, rel):
    for packet in ('foundation-unit-row-cleanup', 'l1map-unit-rows'):
        data = HERE.parent / ('RE-001-node115-'+packet) / 'bodies.bin'
        assert data.read_bytes()[:264] == f[1]
        print('same source body', packet, sha(f[1]))
    for dst, others in [
        (0x3cbfd70, [0x456b4a0, 0x3da63d0, 0x3d01b90, 0x3d034e0]),
        (0x4dbd600, [0x58076c0, 0x5b4de30, 0x4df1640, 0x4df2600]),
    ]:
        code = t.read(dst, t.fde[dst]-dst)
        assert c.byte_progress.compare(f[1], code, rel)['relocation_qualified']
        targets = linked(dst, code, rel)
        delta = [(r['offset'], d) for r, d, own in zip(rel, targets, EXPECTED, strict=True) if d != own]
        assert delta == list(zip([0x4a, 0x83, 0xbb, 0xf6], others))
        print('rejected twin', hex(dst), [(hex(k), hex(v)) for k, v in delta])


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    paths(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    post = {}
    for unit in units(root / 'link', 'retain.map_rows'):
        for fn in unit.funcs:
            post.setdefault(fn[0], []).append((unit, fn))
    public, models = {}, []
    for unit in units(root):
        exports = {s.name for s in unit.st.iter_symbols() if s['st_info']['bind'] != 'STB_LOCAL'}
        for fn in unit.funcs:
            if fn[0] in exports:
                assert fn[0] not in public
                public[fn[0]] = unit, fn
            if 'UniqueKeyState' in fn[0] and c.demangle([fn[0]])[0] == NAME:
                models.append((unit, fn))
    [(obj, f)] = models
    assert frames[A]['end'] == t.fde[A] == A+len(f[1]) == A+264
    code = t.read(A, len(f[1]))
    rel = c.rows_for(f)
    result = c.byte_progress.compare(f[1], code, rel)
    assert result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 220
    counts, bad, _ = c.operand_check(t, obj, f, A)
    assert not bad and linked(A, code, rel) == EXPECTED
    print(hex(A), hex(t.fde[A]), NAME)
    print(sha(f[1]), sha(code), 'raw', result['raw_equal_bytes'], 'outside 220')
    eh = unwind(t, obj, f, frames[A])
    eh['cie_hex'] = check_cie(t, obj, f, frames[A])
    print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
    twins(t, f, rel)
    helpers = {}
    for r, dst, (_, k, sym, add) in zip(rel, EXPECTED, f[2], strict=True):
        assert k == (9 if dst in (FREE, SLOT, PANIC) else 4) and add == -4
        r['destination'] = hex(dst)
        if k == 9:
            r['pointee'] = hex(t.rel[dst])
        print(r['offset'], k, add, dst-A-r['offset']-4, hex(dst))
        if dst in FIXED:
            assert sym.name.endswith(FIXED[dst])
            continue
        owner, child = resolve(obj, sym, public)
        name = c.demangle([child[0]])[0]
        assert 'UniqueKeyState' in name
        r['symbol'] = name
        d = SORT if dst == SLOT else dst
        h = helper(t, owner, child, d)
        assert h['status'] == ('length' if d == SORT else 'qualified')
        print('local', hex(d), h)
        if d == SORT:
            assert h['compiled'] == 328
        [(u, g)] = post[child[0]]
        aux = helper(t, u, g, d)
        assert aux['status'] == 'qualified'
        if frames[d]['lsda'] is not None:
            aux['unwind'] = unwind(t, u, g, frames[d])
            check_cie(t, u, g, frames[d])
        targets = linked(d, t.read(d, t.fde[d]-d), c.rows_for(g))
        assert targets == {
            DROP: [FREE, 0x247cd40, 0x24fd080, FREE, 0x2304f60, RESUME, PANIC],
            SORT: [0x64df498, 0x64df480, 0x3eb96f0, 0x3da63d0, FREE, 0x64df498,
                   FREE, RESUME, 0x36d6e30, RESUME, PANIC],
            VECTOR: [DROP, FREE, FREE, RESUME],
            DEQUE: [0x24af0b0, 0x24af0b0, FREE, 0x24af0b0, FREE, RESUME, PANIC],
            SHRINK: [0x64df508, 0x64df508, 0x64df568, 0x64df588, 0x64df498, FREE, 0x248a140, RESUME],
        }[d]
        print('linked', hex(d), aux, *map(hex, targets))
        for (_, _, symbol, _), va in zip(g[2], targets, strict=True):
            if va not in (0x3eb96f0, 0x3da63d0, 0x24af0b0, 0x248a140, 0x2304f60):
                continue
            [(cu, cf)] = post[symbol.name]
            nested = helper(t, cu, cf, va)
            if va == 0x3da63d0:
                assert nested['compiled'] == 196 and nested['linked'] == 276
            else:
                assert nested['status'] == 'qualified'
            print('nested', hex(va), nested)
        helpers[hex(d)] = dict(local=h, auxiliary=aux)
    assert len(helpers) == 5
    for delta in (-1, 1):
        assert not c.byte_progress.compare(f[1], t.read(A+delta, len(code)), rel)['relocation_qualified']
    masked = {r['offset']+j for r in rel for j in range(4)}
    for i in range(len(code)):
        flip = bytearray(code)
        flip[i] ^= 1
        assert c.byte_progress.compare(f[1], flip, rel)['relocation_qualified'] == (i in masked)
        if i in masked:
            assert linked(A, flip, rel) != EXPECTED
    same = [a for a in t.bylen[len(code)] if 0x2d90000 <= a < 0x2dc0000]
    assert [a for a in same if c.byte_progress.compare(
        f[1], t.read(a, len(code)), rel)['relocation_qualified']] == [A]
    print('qualified only at', hex(A), 'among', len(same), '264-byte FDEs in [0x2d90000,0x2dc0000)')
    print('rejected two shifts and 264 flips with destination checks')
    row = dict(start=A, end=t.fde[A], component='foundation', dependency=None, caller=hex(CALLS[0][0]),
               call_site=hex(CALLS[0][1]), symbol='SmallMap unit tracker '+NAME, rust_symbol=NAME,
               offset=0, body_sha256=sha(f[1]), target_body_sha256=sha(code), unwind=eh,
               comparison=result, raw_equal_bytes=result['raw_equal_bytes'], operands=dict(counts),
               helpers=helpers, relocations=rel)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=1, bytes_total=len(code),
               raw_equal_bytes=row['raw_equal_bytes'], unique_bodies=1, windows=[row])
    return {'bodies.bin': f[1], 'census.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            assert (HERE / file).read_bytes() == data
