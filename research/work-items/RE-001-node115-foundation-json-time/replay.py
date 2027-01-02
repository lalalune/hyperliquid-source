"""RE-001. Match the visitor and test its value-reader attribution independently."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-alt-l1map-insert'))
import census
import rebuild
from fde_extents import eh_frame_records

VISITOR = 0x375be10
RECORD = 0x3759510
SITES = {
    RECORD: ('10MapVisitor', 'visit_map', '6Record'),
    VISITOR: ('10MapVisitor', 'visit_map', '4Time'),
    0x3f4b0a0: ('next_value_seed', '6Record'),
    0x3ef2dc0: ('deserialize_number', '5implsy', 'PrimitiveVisitor'),
    0x38db960: ('PrimitiveVisitor', '5implsy', '3fmt'),
    0x3f4bb00: ('next_value_seed', '4Time'),
    0x3fd2100: ('NaiveDateTimeVisitor', 'deserialize_str'),
    0x472e8c0: ('NaiveDateTimeVisitor', 'visit_str'),
    0x3ef3110: ('deserialize_number', '5implsj', 'PrimitiveVisitor'),
    0x38db760: ('PrimitiveVisitor', '5implsj', '3fmt'),
    0x46de210: ('NaiveDateTimeVisitor', '3fmt'),
}
# PC-relative operand destinations in order, after GOT lookup for type 9.
EXPECTED = {
    RECORD: [0x3f479f0, 0x3f4c9b0, 0x3f4b0a0, 0x43bbf00, 0x635de30,
             0x3cb60e0, 0x79dce8, 0x46f3240, 0x635de30, 0x63f0a50],
    0x3f4b0a0: [0x3ef1a90, 0x40252f0, 0x647dd08, 0x1681da0],
    0x3ef2dc0: [0x3ef1a90, 0x3ef2440, 0x3ef2440, 0x646b0f0, 0x5c54bd0, 0x647b210,
                0x3ef2ab0, 0x4671240, 0x647b210, 0x5c54c30, 0x647dd08, 0x1681da0],
    0x38db960: [0x94518c],
    VISITOR: [0x3f479f0, 0x3f4ca70, 0x3f4bb00, 0x43bbf00, 0x635de30,
              0x3cb8ef0, 0x79dce8, 0x46f3240, 0x635de30, 0x63f0a50],
    0x3f4bb00: [0x3ef1a90, 0x3fd2100, 0x647dd08, 0x1681da0],
    0x3fd2100: [0x3ef1a90, 0x5c56b60, 0x472e8c0, 0x647f458, 0x3ef2ab0,
                0x4671240, 0x647dd08, 0x1681da0],
    0x472e8c0: [0x6405668, 0x6405818, 0x1620be0, 0x1627e60, 0x46f37a0],
    0x3ef3110: [0x3ef1a90, 0x3ef2440, 0x3ef2440, 0x646d730, 0x5c54bd0, 0x647b270,
                0x3ef2ab0, 0x4671240, 0x647b270, 0x5c54c30, 0x647dd08, 0x1681da0],
    0x38db760: [0x94518f],
    0x46de210: [0x457c60],
}


def digest(data):
    return sha256(data).hexdigest()


def extract(directory, t):
    found = {'keys': [], 'plain': []}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('niche_rows-*.rcgu.o')):
        if '.niche_rows.' not in path.name and '.chrono-' not in path.name:
            continue
        obj = census.Obj(path)
        for s in obj.st.iter_symbols():
            i = s['st_shndx']
            if isinstance(i, int) and s.name.startswith('anon.') and s['st_size'] == 432:
                if not (obj.bytes(i) == t.read(0x6405668, 432)):
                    raise AssertionError()
                text = bytearray()
                for off, (kind, sym, add) in sorted(obj.relocs[i].items()):
                    if not ((kind, add) == (1, 0)):
                        raise AssertionError()
                    char = obj.bytes(sym['st_shndx'])
                    if not (char == t.read(t.rel[0x6405668 + off], 1)):
                        raise AssertionError()
                    text += char
                if not (text == b'--T::'):
                    raise AssertionError()
                found['format'] = s.name
        for fn in obj.funcs:
            for a, terms in SITES.items():
                if all(term in fn[0] for term in terms):
                    if not (a not in found):
                        raise AssertionError()
                    found[a] = obj, fn
            if '10MapVisitor' in fn[0] and 'visit_map' in fn[0] and 'Plain' in fn[0]:
                found['plain'].append(len(fn[1]))
            if 'MapKey' in fn[0] and 'deserialize_u64' in fn[0]:
                found['keys'].append(len(fn[1]))
            if '6Record' in fn[0] and 'deserialize_struct' in fn[0] and 'MapVisitor' not in fn[0]:
                found['struct'] = len(fn[1])
    if not (found['plain'] == [436, 436] and found['keys'] == [175, 175]):
        raise AssertionError()
    if not (found['struct'] == 1527):
        raise AssertionError()
    if not (all(s.name == found['format'] for _, _, s, _ in found[0x472e8c0][1][2][:2])):
        raise AssertionError()
    return found


def unwind(t, f, obj, fn):
    # The FDE's initial location and LSDA are PC32 relocations.
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    rel = obj.relocs[i]
    loc, = [x for x, (k, s, add) in rel.items() if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    if not (rel[cie + 19][1].name == 'DW.ref.rust_eh_personality'):
        raise AssertionError()
    if not (rel[loc + 9][0] == 2 and rel[loc + 9][2] == 0):
        raise AssertionError()
    j = rel[loc + 9][1]['st_shndx']
    if not (obj.sections[j].name == '.gcc_except_table.' + fn[0]):
        raise AssertionError()
    table = obj.bytes(j)
    if not (table and t.read(f['lsda'], len(table)) == table):
        raise AssertionError()
    for offset, va, fields in [(cie, f['cie'], range(19, 23)),
                               (start, f['fde'], [*range(4, 12), *range(17, 21)])]:
        size = 4 + struct.unpack_from('<I', raw, offset)[0]
        capture = t.read(va, size)
        if not (all(x == y or n in fields for n, (x, y) in enumerate(
            zip(capture, raw[offset:offset+size], strict=True)))):
            raise AssertionError()
    if not (t.rel[0x64efa28] == 0x5cad7b0):
        raise AssertionError()
    return table.hex()


def resolve(t, a, code, rel, model=None):
    bindings = []
    for r, want in zip(rel, EXPECTED[model or a], strict=True):
        x = r['offset']
        dest = a + x + 4 + struct.unpack_from('<i', code, x)[0]
        if not (r['type'] in (2, 4, 9)):
            raise AssertionError()
        if r['type'] == 2:
            if not (r['addend'] == (428 if dest == 0x6405818 else -4)):
                raise AssertionError()
        else:
            if not (r['addend'] == -4):
                raise AssertionError()
        value = t.rel.get(dest) if r['type'] == 9 else dest
        if not (value == want):
            raise AssertionError((hex(a), hex(x), hex(dest), value))
        if r['type'] != 2 and value != 0x63f0a50:
            if not (value in t.fde):
                raise AssertionError()
        bindings.append([hex(dest), hex(value)])
    return bindings


def compare(t, target, frames, directory):
    built = extract(directory, t)
    rows = []
    for a in SITES:
        obj, fn = built[a]
        code, body = target.body(a), fn[1]
        if not (len(code) == len(body) == t.fde[a] - a):
            raise AssertionError()
        rel = census.rows_for(fn)
        names = census.demangle([r.pop('symbol') for r in rel])
        names = ['anon.' if name.startswith('anon.') else name for name in names]
        result = census.byte_progress.compare(body, code, rel)
        if not (result['relocation_qualified']):
            raise AssertionError()
        bound = resolve(t, a, code, rel)
        name, = census.demangle([fn[0]])
        rows.append(dict(start=a, end=t.fde[a], symbol=name, relocations=rel,
                         names=names, bindings=bound, body_sha256=digest(body),
                         target_body_sha256=digest(code), **result))
        print(hex(a), len(body), result['raw_equal_bytes'], result['equal_non_relocation_bytes'])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if not (built[VISITOR][1][0] != built[RECORD][1][0]):
        raise AssertionError()
    pool = bytearray()
    for row, (a, caller, site, other, model) in zip(rows[:2], [
        (RECORD, 0x3ca5930, 0x3ca5b76, VISITOR, 'Record'),
        (VISITOR, 0x3c889f0, 0x3c88c22, RECORD, 'Time'),
    ], strict=True):
        f, = [r for r in frames if r['start'] == a]
        obj, fn = built[a]
        if not (census.operand_check(t, obj, fn, a)[1:] == ([], [b'duplicate key'])):
            raise AssertionError()
        table = unwind(t, f, obj, fn)
        row.update(component='foundation', dependency=None, offset=len(pool), exception_table=table,
                   caller=hex(caller), call_site=hex(site), **{k: f[k] for k in ('fde','cie','lsda')})
        row['symbol'] = 'JSON map [representative key] ' + row['symbol']
        if not ((site, 5, 'call', hex(a)) in md.disasm_lite(target.body(caller), caller)):
            raise AssertionError()
        primitive = 'u64' if a == RECORD else 'usize'
        if not (f'<<{primitive} as serde_core::de::Deserialize>' in row['names'][1]):
            raise AssertionError()
        if not (all('niche_rows::' + model in row['names'][i] for i in [2, 3, 5])):
            raise AssertionError()
        if not (len(target.body(EXPECTED[a][1])) == 184):
            raise AssertionError()
        changed = bytearray(target.body(a))
        changed[row['relocations'][2]['offset']] ^= 1
        for address, control in [(a, changed), (other, target.body(other))]:
            if not (census.byte_progress.compare(fn[1], control, row['relocations'])['relocation_qualified']):
                raise AssertionError()
            try:
                resolve(t, address, control, row['relocations'], a)
            except AssertionError:
                pass
            else:
                raise ValueError('accepted a different destination')
        pool.extend(fn[1])
    record = list(md.disasm_lite(target.body(0x40252f0), 0x40252f0))
    if not (len(target.body(0x40252f0)) == 1647):
        raise AssertionError()
    if not (any(m == 'cmp' and op == 'byte ptr [rax], 0x74' for _, _, m, op in record)):
        raise AssertionError()
    if not (sum(m == 'call' and op == '0x3fd2100' for _, _, m, op in record) == 2):
        raise AssertionError()
    grow = [(m, op) for _, _, m, op in md.disasm_lite(target.body(0x43bbf00), 0x43bbf00)]
    if not (('mov', 'r9d, 0x18') in grow and ('mov', 'r8d, 8') in grow):
        raise AssertionError()
    if not (target.plt_import(0x63f0a50) == '_Unwind_Resume'):
        raise AssertionError()
    for key, number, tables, fmt, literal, label in [
        (0x3f4ca70, 0x3ef3110, [0x646d730, 0x647b270], 0x38db760, 0x94518f, b'usize'),
        (0x3f4c9b0, 0x3ef2dc0, [0x646b0f0, 0x647b210], 0x38db960, 0x94518c, b'u64'),
    ]:
        if not ((key + 0x36, 5, 'call', hex(number)) in md.disasm_lite(target.body(key), key)):
            raise AssertionError()
        for x, slot in zip([0x10c, 0x131], tables):
            if not (number + x + 4 + struct.unpack_from('<i', target.body(number), x)[0] == slot):
                raise AssertionError()
            if not (t.rel[slot + 24] == fmt):
                raise AssertionError()
        code = target.body(fmt)
        if not (fmt + 18 + struct.unpack_from('<i', code, 14)[0] == literal):
            raise AssertionError()
        if not (code[19] == len(label) and t.read(literal, len(label)) == label):
            raise AssertionError()
        print('key', hex(key), hex(number), hex(fmt), hex(literal), label.decode())
    if not (t.read(0x457c60, 32) == b'a formatted date and time string'):
        raise AssertionError()
    if not (t.rel[0x647f458 + 24] == 0x46de210):
        raise AssertionError()
    vt = built[0x3fd2100][1][2][3][2]['st_shndx']
    owner = built[0x3fd2100][0]
    if not (owner.bytes(vt) == t.read(0x647f458, 32)):
        raise AssertionError()
    if not (owner.relocs[vt][24][1].name == built[0x46de210][1][0]):
        raise AssertionError()
    if not (t.read(t.rel[0x647dd08], 60).endswith(b'serde_json/src/read.rs')):
        raise AssertionError()
    if not (struct.unpack('<QII', t.read(0x647dd10, 16)) == (60, 570, 9)):
        raise AssertionError()
    # Generated panic Location has a different file and line on this fork.
    location = built[0x3fd2100][1][2][6][2]['st_shndx']
    _, line, column = struct.unpack_from('<QII', owner.bytes(location), 8)
    print('read.rs 570:9 target, build line/column', line, column)
    if not ((line, column) != (570, 9)):
        raise AssertionError()
    doc = dict(target_sha256=census.SHA, windows_total=2, bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows[:2]),
               windows=rows[:2], unregistered_helpers=rows[2:])
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('directories', nargs=2, type=Path)
    p.add_argument('--write', action='store_true')
    args = p.parse_args()
    if not (args.directories[0].resolve() != args.directories[1].resolve()):
        raise AssertionError()
    t, target = census.Target(), rebuild.Target()
    cies, frames = eh_frame_records(t.raw)
    for f in frames:
        if f['start'] in (VISITOR, RECORD):
            if not (cies[f['cie']]['personality_slot'] == 0x64efa28):
                raise AssertionError()
    print('node115', digest(t.raw))
    first, second = [compare(t, target, frames, d) for d in args.directories]
    if not (first == second):
        raise AssertionError()
    for file, data in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE / file).write_bytes(data)
        if not ((HERE / file).read_bytes() == data):
            raise AssertionError()
        print(file, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified two builds, CFI, LSDA, xref, format, vtable, opcode and destination controls')
    print('excluded Plain 436/437, key 175/184, record 1527/1647, swapped visitor bindings')
