"""RE-001 #3906. Compare two unit-key visitor callees in separate compilation contexts."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census, digest, eh_frame_records, rebuild

COLLECT, DROP = 0x3cbfd70, 0x3da63d0
FREE, PANIC, SORT = 0x64df4a0, 0x64df4c0, 0x64e8330
RESUME = 0x63f0a50
GOT = {FREE: 0x635de30, PANIC: 0x1680cab, SORT: 0x3702550}
EXPECTED = {
    COLLECT: [0x456b4a0, DROP, FREE, SORT, 0x3d01b90, PANIC, FREE, RESUME, 0x3d034e0, RESUME, PANIC],
    DROP: [FREE, 0x393eea0, 0x458c7f0, FREE, 0x3d89910, RESUME, PANIC],
}
ROLES = {
    FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', SORT: 'driftsort_main',
    RESUME: '_Unwind_Resume', 0x456b4a0: 'shrink_to', DROP: 'Drop>::drop',
    0x3d01b90: 'drop_in_place', 0x3d034e0: 'VecDeque', 0x393eea0: 'IntoIter',
    0x458c7f0: 'VecDeque', 0x3d89910: 'drop_in_place',
}


def xrefs(t):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = {COLLECT: [], DROP: []}
    for start in [0x3747480, 0x37511f0, COLLECT, DROP]:
        end = t.fde[start]
        seq = list(md.disasm_lite(t.read(start, end-start), start))
        assert seq[-1][0] + seq[-1][1] == end
        for pc, _, op, arg in seq:
            if op == 'call' and arg in (hex(COLLECT), hex(DROP)):
                refs[int(arg, 16)].append([hex(start), hex(pc)])
        if start == COLLECT:
            assert [(op, arg) for _, _, op, arg in seq if op == 'cmp'] == [
                ('cmp', 'rsi, 2'), ('cmp', 'rsi, 0x15')]
            assert any(arg == 'rax, 0x8000000000000001' for _, _, _, arg in seq)
        elif start == DROP:
            assert [arg for _, _, op, arg in seq if op == 'shl'] == ['rsi, 6'] * 2
            assert sum(op == 'add' and arg == 'rbx, 0x28' for _, _, op, arg in seq) == 2
    assert [p for _, p in refs[COLLECT]] == ['0x374764a', '0x3751351']
    assert [p for _, p in refs[DROP]] == ['0x37476dc', '0x375130f', '0x3cbfdf2']
    print(refs)
    return refs


def bind(t, a, code, fields):
    for r, addr in zip(fields, EXPECTED[a], strict=True):
        assert (r['type'], r['addend']) == (9 if addr in GOT else 4, -4)
        i = r['offset']
        assert a + i + 4 + struct.unpack_from('<i', code, i)[0] == addr
        if addr in GOT:
            assert t.rel[addr] == GOT[addr]
        assert addr == RESUME or GOT.get(addr, addr) in t.fde


def functions(paths):
    funcs = []
    for p in sorted(paths):
        obj = census.Obj(p)
        funcs.extend((obj, f) for f in obj.funcs)
    return funcs


def compare(t, frames, refs, directory):
    prior = functions(directory.glob('driver.rows.*.rcgu.o'))
    local = functions((directory / 'x86_64-unknown-linux-gnu/release/deps').glob('row_cleanup-*.row_cleanup.*.rcgu.o'))
    rows = []
    pool = b''
    for a, funcs, other in [(COLLECT, prior, local), (DROP, local, prior)]:
        code = t.read(a, t.fde[a]-a)
        def wanted(f):
            if a == COLLECT:
                return census.demangle([f[0]])[0].startswith(('rows::from_unique_rows::<', 'row_cleanup::from_rows::<'))
            return '3VecTu' in f[0] and '4Drop4drop' in f[0] and 'raw_vec' not in f[0]
        (obj, fn), = [(o, f) for o, f in funcs if wanted(f)]
        (_, miss), = [(o, f) for o, f in other if wanted(f)]
        assert len(miss[1]) == (257 if a == COLLECT else 196)
        print('other context', hex(a), len(miss[1]), digest(miss[1]))
        body = fn[1]
        symbol, = census.demangle([fn[0]])
        fields = census.rows_for(fn)
        labels = census.demangle([s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')
                                  for _, _, s, _ in fn[2]])
        for r, label, dest in zip(fields, labels, EXPECTED[a], strict=True):
            r.pop('symbol')
            assert ROLES[dest] in label, (label, ROLES[dest])
            i = r['offset']
            assert body[i:i+4] == bytes(4)
        metrics = census.byte_progress.compare(body, code, fields)
        assert metrics['relocation_qualified']
        print(hex(a), len(code), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'], symbol)
        bind(t, a, code, fields)
        assert not census.operand_check(t, obj, fn, a)[1]
        for altered in [t.read(a+1, len(body)), bytes([code[0]^1])+code[1:]]:
            assert not census.byte_progress.compare(body, altered, fields)['relocation_qualified']
        for field in fields:
            altered = bytearray(code)
            altered[field['offset']] ^= 1
            assert census.byte_progress.compare(body, altered, fields)['relocation_qualified']
            try:
                bind(t, a, altered, fields)
            except AssertionError:
                continue
            raise AssertionError('accepted a changed destination')
        if a == COLLECT:
            twin = 0x4dbd600
            assert t.fde[twin]-twin == len(body)
            twin_body = t.read(twin, len(body))
            assert census.byte_progress.compare(body, twin_body, fields)['relocation_qualified']
            changed = [hex(r['offset']) for r in fields if
                       a+struct.unpack_from('<i', code, r['offset'])[0] !=
                       twin+struct.unpack_from('<i', twin_body, r['offset'])[0]]
            print('twin with changed bindings', hex(twin), changed)
            assert changed == ['0x4a', '0x83', '0xbb', '0xf6']
            swapped = bytearray(code)
            struct.pack_into('<i', swapped, 0x83, 0x5b4de30 - a - 0x87)
            assert census.byte_progress.compare(body, swapped, fields)['relocation_qualified']
            try:
                bind(t, a, swapped, fields)
            except AssertionError:
                print('rejected vector cleanup taken from the twin constructor')
            else:
                raise AssertionError('accepted the other vector drop')
            assert digest(body) == 'b2d056e4b30edcf8c6c490e6786efe41b10cb8d75106a1bd492998c9892e283b'
        frame = frames[a]
        table = unwind(t, frame, obj, fn)
        print('LSDA', table)
        bindings = [[hex(x), hex(GOT.get(x, x))] for x in EXPECTED[a]]
        print('bindings', bindings)
        rows.append(dict(**frame, offset=len(pool), component='foundation',
                         dependency='rust-alloc' if a == DROP else None,
                         symbol=symbol+' (unit-key layout witness)', callers=refs[a],
                         relocations=fields, names=labels, bindings=bindings, exception_table=table,
                         body_sha256=digest(body), target_body_sha256=digest(code), **metrics))
        pool += body
    return pool, rows


def unwind(t, f, obj, fn):
    # The FDE's initial location and LSDA are PC32 relocations.
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    rel = obj.relocs[i]
    loc, = [x for x, (k, s, add) in rel.items() if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    assert rel[cie + 19][1].name == 'DW.ref.rust_eh_personality'
    assert rel[loc + 9][0] == 2 and rel[loc + 9][2] == 0
    j = rel[loc + 9][1]['st_shndx']
    assert obj.sections[j].name == '.gcc_except_table.' + fn[0]
    table = obj.bytes(j)
    assert table and t.read(f['lsda'], len(table)) == table
    for offset, va, fields in [(cie, f['cie'], range(19, 23)),
                               (start, f['fde'], [*range(4, 12), *range(17, 21)])]:
        size = 4 + struct.unpack_from('<I', raw, offset)[0]
        target_size = 4 + struct.unpack('<I', t.read(va, 4))[0]
        assert size == target_size
        if offset == start:
            print('FDE sizes', size, target_size)
            print(hex(va), "object", raw[offset:offset+size].hex(), "target", t.read(va,target_size).hex())
        capture = t.read(va, size)
        assert _strict_all(x == y or n in fields for n, (x, y) in enumerate(
            zip(capture, raw[offset:offset+size], strict=True)))
    assert t.rel[0x64efa28] == 0x5cad7b0
    return table.hex()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t = census.Target()
    print('node115', digest(t.raw))
    assert rebuild.Target().plt_import(0x63f0a50) == '_Unwind_Resume'
    refs = xrefs(t)
    _, records = eh_frame_records(t.raw)
    frames = {r['start']: r for r in records if r['start'] in EXPECTED}
    first, second = [compare(t, frames, refs, path) for path in args.dirs]
    assert first == second
    pool, rows = first
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified both builds, CFI, LSDA, shift, bit flip and all displacement controls')
