"""RE-001, #115. Follow both Unvalidated readers to typed extension diagnostics."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, digest, eh_frame_records, rebuild, unwind

MAP = 0x3726020
DEST = [0x64df480, 0x7db279, 0x2f65080, 0x7db279, 0x2f52ce0, 0x64e6560,
        0x3cb4390, 0x64df4a0, 0x64df4a0, 0x64df4a0, 0x79dce8, 0x30466c0,
        0x64df498, 0x36cf290, 0x36d68b0, 0x63f0a50, 0x64df4a0, 0x36d68b0,
        0x63f0a50, 0x36d68b0, 0x63f0a50]
GOT = {0x64df480: 0x6355830, 0x64e6560: 0x43bc3d0, 0x64df4a0: 0x635de30,
       0x64df498: 0x141e264}
PATHS = [(2, 'PerpCoin', 0x64d200, 0x421ab40, 0x6483c08, 0x7c82e8),
         (4, 'DecimalString', 0x649b54, 0x421e8c0, 0x6483b58, 0x7c81b5)]


def load(folder):
    defs, funcs, maps = {}, {}, []
    for path in sorted(folder.glob('umaps.umaps.*.rcgu.o')):
        obj = c.Obj(path)
        for s in obj.st.iter_symbols():
            if s.name.startswith('anon.') and isinstance(s['st_shndx'], int):
                defs[s.name] = obj, s
        for fn in obj.funcs:
            funcs.setdefault(fn[0], []).append((obj, fn))
            if all(x in fn[0] for x in ('4Rows', 'visit_map', 'rmp_serde', 'Unvalidated')):
                maps.append((obj, fn))
    entry, = maps
    return defs, funcs, entry


def symbol(obj, fn, index):
    s = fn[2][index][2]
    return s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')


def bindings(code, a, rel):
    return [a+x['offset']+4+struct.unpack_from('<i', code, x['offset'])[0] for x in rel]


def compare(t, target, frame, base):
    defs, funcs, (obj, fn) = load(base/'unvalmodel')
    _, control, (alt, wrong) = load(base/'no_string')
    if not (wrong[1] == fn[1]):
        raise AssertionError()
    helpers = {}

    def qualify(unit, func, va, expected=None):
        code, body = target.body(va), func[1]
        if not (len(code) == len(body)):
            raise AssertionError()
        rel = c.rows_for(func)
        if not (all(k in (2, 4, 9) for _, k, _, _ in func[2])):
            raise AssertionError()
        extra = [(x, k, add) for x, k, _, add in func[2] if add != -4]
        if not (extra == ([(0xc5, 2, 896)] if va == 0x3220210 else [])):
            raise AssertionError()
        dest = bindings(code, va, rel)
        if expected:
            if not (dest == expected):
                raise AssertionError()
        metrics = c.byte_progress.compare(body, code, rel)
        if not (metrics['relocation_qualified'] and not c.operand_check(t, unit, func, va)[1]):
            raise AssertionError()
        print(hex(va), len(body), metrics['raw_equal_bytes'], metrics['equal_non_relocation_bytes'],
              len(rel), digest(body))
        if va != MAP:
            helpers[hex(va)] = dict(symbol=c.demangle([func[0]])[0], body_sha256=digest(body),
                                    target_sha256=digest(code), destinations=list(map(hex, dest)), relocations=rel, **metrics)
        return metrics

    metrics = qualify(obj, fn, MAP, DEST)
    for i, (_, kind, sym, _) in enumerate(fn[2]):
        dest = DEST[i]
        if kind == 2:
            owner, s = (obj, sym) if obj.referent(sym, 0) else defs[sym.name]
            j, start, _ = owner.referent(s, 0)
            literal = {0x7db279: b'Unvalidated', 0x79dce8: b'duplicate key'}[dest]
            if not (owner.bytes(j)[start:start+len(literal)] == t.read(dest, len(literal)) == literal):
                raise AssertionError()
        elif kind == 9:
            if not (t.rel[dest] == GOT[dest] and GOT[dest] in t.fde):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (symbol(obj, fn, i) == target.plt_import(dest) == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (dest in t.fde):
                raise AssertionError()
    for index, name, table, ext, desc, label in PATHS:
        va = DEST[index]
        (reader, call), = funcs[symbol(obj, fn, index)]
        (_, short), = control[symbol(alt, wrong, index)]
        if not (name in c.demangle([call[0]])[0] and len(short[1]) == 692):
            raise AssertionError()
        print(name, 'without standalone String', len(short[1]), digest(short[1]))
        qualify(reader, call, va, [0x3220210, 0x64622f0, 0x64622f0, table, ext])
        if not (call[1][0x35:0x3a] == bytes.fromhex('ba01000000')):
            raise AssertionError()
        i = call[2][3][2]['st_shndx']
        if not (len(reader.relocs[i]) == 18):
            raise AssertionError()
        for off in range(0, 72, 4):
            kind, sym, add = reader.relocs[i][off]
            if not (kind == 2 and sym['st_shndx'] == call[3]):
                raise AssertionError()
            x = struct.unpack('<i', t.read(table+off, 4))[0]
            if not (0 <= add-off == table+x-va < len(call[1])):
                raise AssertionError()
        (unit, handler), = funcs[symbol(reader, call, 4)]
        qualify(unit, handler, ext, [0x64622f0, 0x3917280, desc, 0x6483b20, 0x2f7fe90, 0x37feb50])
        for j, pointer, text in [(0, 0x7930c4, b'failed to fill whole buffer'),
                                 (2, label, f'tuple struct {name} with 1 element'.encode())]:
            sym = handler[2][j][2]
            owner, s = (unit, sym) if unit.referent(sym, 0) else defs[sym.name]
            i, off, _ = owner.referent(s, 0)
            k, ref, add = owner.relocs[i][off]
            ix, pos, _ = owner.referent(ref, add)
            slot = desc if j == 2 else 0x64622f0
            if not (k == 1 and t.rel[slot] == pointer):
                raise AssertionError()
            if not (owner.bytes(i)[off+8:off+16] == t.read(slot+8, 8) == struct.pack('<Q', len(text))):
                raise AssertionError()
            if not (owner.bytes(ix)[pos:pos+len(text)] == t.read(pointer, len(text)) == text):
                raise AssertionError()
            print(hex(slot), hex(pointer), text.decode())
        sym = handler[2][3][2]
        owner, s = (unit, sym) if unit.referent(sym, 0) else defs[sym.name]
        i, off, _ = owner.referent(s, 0)
        if not (owner.bytes(i)[off:off+32] == t.read(0x6483b20, 32)):
            raise AssertionError()
        if not (owner.relocs[i][off+24][0] == 1 and t.rel[0x6483b38] == 0x5c4f180):
            raise AssertionError()
        if index == 2:
            common = symbol(reader, call, 0)
            (string_obj, string_fn), = funcs[common]
            qualify(string_obj, string_fn, 0x3220210)
        else:
            if not (symbol(reader, call, 0) == common):
                raise AssertionError()
    body, code, rel = fn[1], target.body(MAP), c.rows_for(fn)
    for r in rel:
        r.pop('symbol')
    names = c.demangle([symbol(obj, fn, i) if k != 2 else 'data'
                        for i, (_, k, _, _) in enumerate(fn[2])])
    if not ('grow_one' in names[5] and 'from_unique_rows' in names[6]):
        raise AssertionError()
    if not ('PerpCoin' in names[6] and 'DecimalString' in names[6]):
        raise AssertionError()
    for i in (6, 11, 13, 14):
        sym = fn[2][i][2]
        if isinstance(sym['st_shndx'], int):
            helper, = [f for f in obj.funcs if f[3] == sym['st_shndx'] and f[4] == sym['st_value']]
            unit = obj
        else:
            (unit, helper), = funcs[symbol(obj, fn, i)]
        if len(helper[1]) == len(target.body(DEST[i])):
            qualify(unit, helper, DEST[i])
        else:
            print('extent mismatch', hex(DEST[i]), len(helper[1]), len(target.body(DEST[i])))

    def valid(buf):
        return (len(buf) == len(body) and bindings(buf, MAP, rel) == DEST
                and c.byte_progress.compare(body, buf, rel)['relocation_qualified'])

    if not (valid(code) and not valid(code[:-1]) and not valid(code+b'\0')):
        raise AssertionError()
    if not (not valid(t.read(MAP+1, len(body)))):
        raise AssertionError()
    for i in range(len(body)):
        changed = bytearray(code)
        changed[i] ^= 1
        if not (not valid(changed)):
            raise AssertionError()
    swapped = bytearray(code)
    for i, j in [(2, 4), (4, 2)]:
        pos = rel[i]['offset']
        struct.pack_into('<i', swapped, pos, DEST[j]-MAP-pos-4)
    if not (c.byte_progress.compare(body, swapped, rel)['relocation_qualified'] and not valid(swapped)):
        raise AssertionError()
    lsda = unwind(t, frame, obj, fn)
    print('LSDA bytes', len(lsda)//2, 'rejected swapped readers and all low-bit flips')
    row = dict(start=MAP, end=frame['end'], offset=0, component='foundation', dependency=None,
               symbol='L1Map MessagePack (model) ' + c.demangle([fn[0]])[0],
               body_sha256=digest(body), target_body_sha256=digest(code),
               relocations=rel, names=names, destinations=list(map(hex, DEST)), exception_table=lsda,
               **{k: frame[k] for k in ('cie','fde','lsda')}, **metrics)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=metrics['raw_equal_bytes'], windows=[row], unregistered_helpers=helpers)
    return body, json.dumps(doc, indent=2).encode() + b'\n'


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print('node115', c.SHA, 'capstone', capstone.__version__)
    cies, records = eh_frame_records(t.raw)
    frame, = [f for f in records if f['start'] == MAP]
    if not (cies[frame['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if not ((0x327e495, 5, 'call', hex(MAP)) in md.disasm_lite(target.body(0x327e360), 0x327e360)):
        raise AssertionError()
    ins = list(md.disasm_lite(target.body(MAP), MAP))
    for site, op, dest in [(0x3726053, 'je', 0x37261b7), (0x3726118, 'jne', 0x3726240),
                           (0x3726158, 'jne', 0x372626c), (0x3726220, 'je', 0x3726377)]:
        if not ((site, 6, op, hex(dest)) in ins):
            raise AssertionError()
    first, second = [compare(t, target, frame, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for name, blob in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(blob)
        if not ((HERE/name).read_bytes() == blob):
            raise AssertionError()
        print(name, digest(blob))
    c.HERE = HERE
    c.verify()
