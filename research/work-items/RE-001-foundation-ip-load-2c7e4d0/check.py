"""Static comparison for the IpOverrides watcher constructor at 0x2c7e4d0."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
import json
import struct
import sys

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, rebuild, eh_frame_records

A = 0x2c7e4d0
ONCE = [0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278, 0x64df9f0]
FIELDS = [
    0x64e0950, 0x64df480, 0x64df508, 0x64f01d8, 0x26a4e10, 0x60ebfa,
    0x644dcd8, 0x64df6a0, 0x64e0a10, 0x26a3930, 0x64df4a0, 0x64f01d8,
    0x64dfc28, 0x43dc01, 0x2600610, 0x43b857, 0x644db68, 0x64e0b18,
    0x64df4a0, *ONCE, *ONCE, *ONCE, 0x64df498, 0x2c9ef10, 0x64df4c0,
    0x64df4c0, 0x64df4a0, 0x2c9ef10, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x64df4c0,
]
GOT = {
    0x64e0950: 0x1500d20, 0x64df480: 0x6355830, 0x64df6a0: 0x1680c30,
    0x64e0a10: 0x15027d0, 0x64df4a0: 0x635de30, 0x64dfc28: 0x1457050,
    0x64e0b18: 0x150b310, 0x64df9f0: 0x5c87d50, 0x64df498: 0x141e264,
    0x64df4c0: 0x1680cab,
}
HELPERS = {0x26a4e10: 'write_value', 0x26a3930: 'read_from_file',
           0x2600610: 'LimitedDisplay', 0x2c9ef10: 'drop_in_place'}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def digest(data):
    return sha256(data).hexdigest()


def stores(buf):
    """Evaluate the straight-line suffix after path and vector-zero stores."""
    regs, out = {}, {}
    cursor = 0x2ca
    for ins in MD.disasm(buf[cursor:0x30b], cursor):
        assert ins.address == cursor and ins.mnemonic in ('mov', 'movabs')
        cursor += ins.size
        dst, src = ins.operands
        if src.type == X86_OP_IMM:
            val = src.imm
        elif src.type == X86_OP_REG:
            val = regs[ins.reg_name(src.reg)]
        else:
            assert src.type == X86_OP_MEM and not src.mem.index and not src.mem.segment
            assert ins.reg_name(src.mem.base) == 'rsp' and src.mem.disp == 0x70 and src.size == 8
            val = 'error'
        if dst.type == X86_OP_REG:
            assert ins.reg_name(dst.reg) in ('rax', 'rcx') and dst.size == 8
            regs[ins.reg_name(dst.reg)] = val
        else:
            assert dst.type == X86_OP_MEM and not dst.mem.index and not dst.mem.segment
            assert ins.reg_name(dst.mem.base) == 'rbx' and dst.mem.disp not in out
            out[dst.mem.disp] = (dst.size, val)
    assert cursor == 0x30b
    return out


def address(buf, off, base=A):
    return base + off + 4 + struct.unpack_from('<i', buf, off)[0]


def callers(t, target):
    for parent, site, loc in [(0x2aeaef0, 0x2aec55f, 0x6447b60), (0x2cb6500, 0x2cb7b7f, 0x644df90)]:
        seq = list(MD.disasm_lite(target.body(parent), parent))
        i = seq.index((site, 5, 'call', hex(A)))
        assert seq[i-3][:3] == (site-23, 7, 'lea') and seq[i-3][3].startswith('rdx, [rip')
        assert address(t.read(site-23, 7), 3, site-23) == loc
        assert struct.unpack('<QII', t.read(loc+8, 16)) == (16, 303, 96)
        assert t.read(t.rel[loc], 16) == b'node/src/node.rs'
        print('caller', hex(parent), hex(site), hex(loc), 'node/src/node.rs 303 96')
    assert struct.unpack('<QII', t.read(0x644db70, 16)) == (33, 119, 17)
    assert t.read(t.rel[0x644db68], 33) == b'base/src/file_mod_time_tracker.rs'


def unwind(t, frame, obj, fn):
    sec, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    rel = obj.relocs[sec]
    loc, = [x for x, (k, s, add) in rel.items() if k == 2 and not add and s['st_shndx'] == fn[3]]
    data = obj.bytes(sec)
    fde = loc - 8
    cie = fde + 4 - struct.unpack_from('<I', data, fde+4)[0]
    assert rel[cie+19][1].name == 'DW.ref.rust_eh_personality'
    assert t.rel[0x64efa28] == 0x5cad7b0
    raw, actual = data[cie:cie+32], t.read(frame['cie'], 32)
    assert raw[:19] == actual[:19] and raw[23:] == actual[23:]
    assert rel[loc+9][0] == 2 and rel[loc+9][2] == 0
    table = obj.bytes(rel[loc+9][1]['st_shndx'])
    assert table and t.read(frame['lsda'], len(table)) == table
    raw = data[fde:fde+4+struct.unpack_from('<I', data, fde)[0]]
    actual = t.read(frame['fde'], 4+struct.unpack('<I', t.read(frame['fde'], 4))[0])
    assert raw[12:17] == actual[12:17] and raw[21:len(actual)] == actual[21:]
    assert len(raw) >= len(actual) and not any(raw[len(actual):])
    print('FDE source', raw.hex(), 'target', actual.hex())
    print('LSDA', hex(frame['lsda']), len(table), table.hex())
    return table.hex()


def writers(t, target, frames, directory, units, offset):
    objects, functions, definitions = {}, {}, {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    paths = sorted(deps.glob('tracker_harness-*.tracker_harness.*.rcgu.o'))
    for path in paths:
        obj = c.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                definitions[sym.name] = obj, sym
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append(fn)
            if 'IpOverrides' in fn[0] and 'serialize' in fn[0]:
                label, = c.demangle([fn[0]])
                if label.startswith('<tracker_harness::IpOverrides as serde_core::ser::Serialize>'):
                    objects[0x2acc860 if 'serde_json::' in label else 0x2accb90] = (obj, fn, label)
    assert len(objects) == 2
    selected = 0x2acc860 if units == 16 else 0x2accb90
    writer = target.body(0x26a4e10)
    results = {}
    for va, field, token, eq_sites, keys in [
        (0x2acc860, 0x1c9, 'serde_json::', (0x37, 0xfe), (0xbd, 0x115)),
        (0x2accb90, 0x143, 'rmp_serde::', (0x3d, 0x11f), (0xaa, 0x13d)),
    ]:
        assert writer[field-1] == 0xe8 and address(writer, field, 0x26a4e10) == va
        ref = target.body(va)
        ins = {pc-va: (op, arg) for pc, _, op, arg in MD.disasm_lite(ref, va)}
        for off in eq_sites:
            assert ins[off] == ('call', '0x2e3a710')
        for off, addr, key in zip(keys, (0x605648, 0x60564f), (b'enabled', b'ip_to_override_index')):
            assert ins[off][0] == 'lea' and address(ref, off+3, va) == addr
            assert target.read(addr, len(key)) == key
        if va == 0x2acc860:
            assert ins[0x77] == ('xor', 'al, 1') and ins[0x79] == ('or', 'al, bpl')
            assert ins[0xb7] == ('je', hex(va+0xdc)) and ins[0x10a] == ('jne', hex(va+0x13c))
        else:
            assert ins[0x42] == ('xor', 'al, 1') and ins[0x47] == ('add', 'edx, ebp')
            assert ins[0xa1] == ('je', hex(va+0xfd)) and ins[0x130] == ('jne', hex(va+0x237))
        obj, fn, label = objects[va]
        body = fn[1]
        if va != selected:
            assert len(body) != len(ref)
            print('other profile', units, hex(va), len(body), len(ref), digest(body))
            continue
        assert token in label and len(body) == len(ref)
        frame, = [f for f in frames if f['start'] == va]
        rel = c.rows_for(fn)
        metrics = c.byte_progress.compare(body, ref, rel)
        assert metrics['relocation_qualified']
        _, bad, strings = c.operand_check(t, obj, fn, va)
        assert not bad and strings == [b'enabled', b'ip_to_override_index']
        tail = [0x26b5ce0, 0x64df4c0, 0x26b5ce0, 0x63f0a50, 0x64df4c0]
        if units == 16:
            expected = [0x2e3a710, 0x605648, 0x25a2440, 0x2e3a710, 0x60564f, 0x2591c30,
                        0x64df508, 0x231e050, 0x231e050, 0x64e0b08, *([0x231e050]*3),
                        0x644a978, 0x64df520, 0x644a960, 0x64df848, *tail]
        else:
            expected = [0x2e3a710, 0x25e7670, 0x25e7940, 0x605648, 0x25e8750, 0x25eab50,
                        0x2e3a710, 0x60564f, 0x25e8750, 0x2244970, 0x231dc90, 0x25eab50,
                        0x231e050, *tail]
        got = {0x64df4c0: 0x1680cab, 0x64e0b08: 0x5c54800,
               0x64df520: 0x1681da0, 0x64df848: 0x1681e40}
        names, helpers = [], {}
        print('writer', hex(va), hex(frame['fde']), units, len(body), metrics['raw_equal_bytes'],
              metrics['equal_non_relocation_bytes'], len(rel))
        for r, (off, k, sym, add), dest in zip(rel, fn[2], expected, strict=True):
            assert address(ref, off, va) == dest and add == -4
            r.pop('symbol')
            name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            if k == 2:
                src, data = definitions[name] if not isinstance(sym['st_shndx'], int) else (obj, sym)
                sec, pos, size = src.referent(data, 0)
                if dest in (0x605648, 0x60564f):
                    key = b'enabled' if dest == 0x605648 else b'ip_to_override_index'
                    assert src.bytes(sec)[pos:pos+len(key)] == key
                    name = key.decode()
                else:
                    assert dest in (0x644a960, 0x644a978)
                    location = src.bytes(sec)[pos:pos+24]
                    assert location[16:] == t.read(dest+16, 8)
                    length, line, col = struct.unpack_from('<QII', location, 8)
                    _, path, shift = src.relocs[sec][pos]
                    index, start, _ = src.referent(path, shift)
                    suffix = b'src/ser.rs'
                    assert src.bytes(index)[start:start+length].endswith(suffix)
                    actual, = struct.unpack('<Q', t.read(dest+8, 8))
                    assert t.read(t.rel[dest], actual).endswith(suffix)
                    name = f'src/ser.rs {line} {col}'
                    print('path lengths', length, actual, name)
            elif dest in got:
                assert k == 9 and t.rel[dest] == got[dest] and got[dest] in t.fde
            elif dest == 0x64df508:
                assert k == 9 and name == target.imports[dest] == 'memcpy'
            elif dest == 0x63f0a50:
                assert k == 4 and name == target.plt_import(dest) == '_Unwind_Resume'
            else:
                assert k == 4 and dest in t.fde
                if isinstance(sym['st_shndx'], int):
                    h, = [x for x in obj.funcs if x[3] == sym['st_shndx'] and x[4] == sym['st_value']]
                else:
                    h, = functions[name]
                hb, original = h[1], target.body(dest)
                info = dict(compiled=len(hb), target=len(original), body_sha256=digest(hb),
                            target_sha256=digest(original))
                if len(hb) == len(original):
                    test = c.byte_progress.compare(hb, original, c.rows_for(h))
                    info.update(qualified=test['relocation_qualified'], raw=test['raw_equal_bytes'])
                helpers[hex(dest)] = info
            names.append(name)
        names = c.demangle(names)
        assert 'PartialEq' in names[0] and 'L1Map' in names[0]
        assert 'drop_in_place' in names[-5] and names[-5] == names[-3]
        if units == 16:
            assert 'bool' in names[2] and 'L1Map' in names[5]
        else:
            assert 'write_map_len' in names[1] and 'write_array_len' in names[2]
            assert 'to_u8' in names[5] and names[5] == names[11]
            assert helpers['0x25eab50']['raw'] == 78

        def valid(buf):
            return len(buf) == len(ref) and all(address(buf, r['offset'], va) == want
                for r, want in zip(rel, expected)) and c.byte_progress.compare(
                    body, buf, rel)['relocation_qualified']

        assert valid(ref) and not valid(ref[:-1]) and not valid(ref+b'\0')
        assert not valid(t.read(va+1, len(ref)))
        for i in range(len(ref)):
            changed = bytearray(ref)
            changed[i] ^= 1
            assert not valid(changed)
        i, j = (2, 5) if units == 16 else (1, 2)
        changed = bytearray(ref)
        off = rel[i]['offset']
        struct.pack_into('<i', changed, off, expected[j]-va-off-4)
        assert c.byte_progress.compare(body, changed, rel)['relocation_qualified'] and not valid(changed)
        print('rejected shifted start, both lengths, one bit per byte and redirected call', hex(va+off))
        table = unwind(t, frame, obj, fn)
        results[va] = body, dict(start=va, end=frame['end'], offset=offset, component='node-runtime',
            dependency=None, symbol='Gossip priority configuration (model) '+label,
            body_sha256=digest(body), target_body_sha256=digest(ref), relocations=rel,
            destinations=list(map(hex, expected)), names=names, codegen_units=units,
            got={hex(x): hex(got[x]) for x in expected if x in got}, helpers=helpers,
            fde=frame['fde'], cie=frame['cie'], lsda=frame['lsda'], exception_table=table, **metrics)
    return results[selected]


def check(t, target, frame, directory):
    fs = {}
    selected = []
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('tracker_harness-*.tracker_harness.*.rcgu.o')):
        obj = c.Obj(path)
        for fn in obj.funcs:
            fs.setdefault(fn[0], []).append(fn)
            if 'FileModTimeTracker' in fn[0] and '4load' in fn[0] and c.demangle([fn[0]])[0].endswith('::load'):
                selected.append((obj, fn))
    (obj, fn), = selected
    label, = c.demangle([fn[0]])
    assert label.endswith('FileModTimeTracker<tracker_harness::IpOverrides>>::load')
    body, code, rel = fn[1], target.body(A), c.rows_for(fn)
    assert len(body) == len(code) == 1276
    counts, bad, strings = c.operand_check(t, obj, fn, A)
    assert not bad and len(strings) == 3
    metrics = c.byte_progress.compare(body, code, rel)
    assert not metrics['relocation_qualified']
    print(label, digest(body), digest(code))
    print('raw', metrics['raw_equal_bytes'], 'of', len(body), 'outside',
          metrics['equal_non_relocation_bytes'], 'of', metrics['non_relocation_bytes'])
    print('constants', strings)
    fields = set()
    checked = {}
    for (off, kind, sym, add), va in zip(fn[2], FIELDS, strict=True):
        assert kind in (2, 4, 9) and add == (20 if va == 0x64f01d8 else -4)
        assert off+4 <= len(body) and fields.isdisjoint(range(off, off+4))
        fields.update(range(off, off+4))
        assert address(code, off) == va
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        dest = GOT.get(va, va)
        if va in GOT:
            assert kind == 9 and t.rel[va] == dest and dest in t.fde
        elif va == 0x64df508:
            assert kind == 9 and name == target.imports[va] == 'memcpy'
        elif va == 0x63f0a50:
            assert kind == 4 and name == target.plt_import(va) == '_Unwind_Resume'
        elif va in HELPERS:
            assert kind == (2 if va == 0x2600610 else 4)
            if isinstance(sym['st_shndx'], int):
                helper, = [h for h in obj.funcs if h[3] == sym['st_shndx'] and h[4] == sym['st_value']]
            else:
                helper, = fs[name]
            role, = c.demangle([helper[0]])
            assert HELPERS[va] in role
            if va != 0x2600610:
                assert 'IpOverrides' in role
            h, ref, rows = helper[1], target.body(va), c.rows_for(helper)
            assert len(h) == len(ref)
            result = c.byte_progress.compare(h, ref, rows)
            assert result['relocation_qualified']
            checked[va] = digest(h)
            print('helper', hex(va), role, len(h), result['raw_equal_bytes'],
                  result['equal_non_relocation_bytes'], digest(h), digest(ref))
            print('nested fields', [(hex(r['offset']), hex(address(ref, r['offset'], va)))
                                    for r in rows])
        else:
            assert kind == 2
            if va in (0x64f01c0, 0x64f01d8):
                assert 'ARGUMENTS' in name and va-add-4 == 0x64f01c0
            else:
                name = 'data'
        print(hex(off), kind, add, hex(va), hex(dest), c.demangle([name])[0])
    ins = {pc: (op, args) for pc, _, op, args in MD.disasm_lite(code, 0)}
    for off, expected in [
        (0x35, ('je', '0x69')), (0x90, ('je', '0xdb')), (0xae, ('je', '0xe3')),
        (0x160, ('jne', '0x169')), (0x1a9, ('jne', '0x1c0')), (0x21b, ('jne', '0x320')),
        (0x30b, ('mov', 'rax, rbx')), (0x31f, ('ret', '')),
    ]:
        assert ins[off] == expected
    assert checked.keys() == HELPERS.keys() and len(fields) == 176
    diff = [i for i in range(len(body)) if i not in fields and body[i] != code[i]]
    assert len(diff) == 48 and min(diff) >= 0x2ca and max(diff) < 0x30b
    print('non-field differences', ' '.join(map(hex, diff)))
    assert fields.isdisjoint(range(0x2b3, 0x30b))
    for tag, buf in [('target', code), ('probe', body)]:
        print(tag, 'fallback', buf[0x2b3:0x30b].hex())
        for a, _, op, args in MD.disasm_lite(buf[0x2b3:0x30b], A+0x2b3):
            print(hex(a), op, args)
    model = stores(body)
    assert stores(code) == model == {
        24: (8, 0), 32: (8, 8), 56: (1, 0), 64: (8, 0x4014000000000000),
        72: (4, 0), 88: (8, 'error'), 96: (8, 0xf6401a), 104: (4, 0),
    }

    def agrees(buf):
        if len(buf) != len(body):
            return False
        if any(address(buf, r['offset']) != want for r, want in zip(rel, FIELDS, strict=True)):
            return False
        if any(body[i] != b for i, b in enumerate(buf) if i not in fields and not 0x2ca <= i < 0x30b):
            return False
        try:
            return stores(buf) == model
        except (AssertionError, KeyError, ValueError):
            return False

    assert agrees(code) and not agrees(code[:-1]) and not agrees(code+b'\0')
    assert not agrees(t.read(A+1, len(code)))
    for off in [0x35, 0x2d3, 0x2e3, 0x2f2, 0x302, 0x306, 0x4cb]:
        mutated = bytearray(code)
        mutated[off] ^= 1
        assert not agrees(mutated), hex(off)
    for r in rel:
        mutated = bytearray(code)
        mutated[r['offset']] ^= 1
        assert not agrees(mutated)
    print('rejected truncation extension shift 7 data/code changes and 44 operand changes')
    unwind(t, frame, obj, fn)
    return body, checked


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Assertions are required for this replay.')
    write = sys.argv[-1] == '--write'
    first, second, third, fourth = map(Path, sys.argv[1:-1] if write else sys.argv[1:])
    assert len({p.resolve() for p in (first, second, third, fourth)}) == 4
    assert first.resolve() != second.resolve()
    t, target = c.Target(), rebuild.Target()
    print('node115', c.SHA, 'capstone', capstone.__version__)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == A]
    assert frame['end'] == 0x2c7e9cc and frame['fde'] == 0x118e320
    assert cies[frame['cie']]['personality_slot'] == 0x64efa28
    callers(t, target)
    one = check(t, target, frame, first)
    with redirect_stdout(StringIO()):
        two = check(t, target, frame, second)
    assert one == two
    print('Two builds agree. Constructor remains unmatched.')
    windows, pool = [], bytearray()
    for n, x, y in [(16, first, second), (12, third, fourth)]:
        body, row = writers(t, target, frames, x, n, len(pool))
        with redirect_stdout(StringIO()):
            assert (body, row) == writers(t, target, frames, y, n, len(pool))
        pool.extend(body)
        windows.append(row)
    doc = dict(target_sha256=c.SHA, windows_total=2, bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in windows), windows=windows)
    here = Path(__file__).resolve().parent
    for name, data in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2, sort_keys=True).encode()+b'\n')]:
        if write:
            (here/name).write_bytes(data)
        assert (here/name).read_bytes() == data
        print(name, digest(data))
    c.HERE = here
    c.verify()
