"""RE-001. QuestionSpec over a copied u8 iterator, including set cleanup."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, digest, eh_frame_records, rebuild, unwind

START = 0x2fed9d0
DESC, VTABLE, LOCATION = 0x64648d0, 0x64624d0, 0x6473f88
LENGTH = [DESC, VTABLE, 0x2f7fe90]
FREE = 0x64df4a0
GOT = {FREE: 0x635de30, 0x64df520: 0x1681da0, 0x64df4c0: 0x1680cab}
FIELDS = [
    *LENGTH, 0x3809440, 0x3809440, 0x3c04a20, 0x380b2a0, 0x3804120,
    *(LENGTH * 3), FREE, FREE, 0x390d330, *([LOCATION, 0x64df520] * 4),
    0x392e0b0, 0x64df4c0, FREE, FREE, 0x63f0a50,
]


def data(t, defs, obj, sym, dest):
    if not isinstance(sym['st_shndx'], int):
        obj, sym = defs[sym.name]
    i, off, _ = obj.referent(sym, 0)
    if not (off == 0):
        raise AssertionError()
    buf = obj.bytes(i)
    (slot, (kind, ref, add)), = obj.relocs[i].items()
    if not (kind == 1):
        raise AssertionError()
    if dest == VTABLE:
        if not (slot == 24 and add == 0 and buf == t.read(dest, 32)):
            raise AssertionError()
        if not (t.rel[dest+24] == 0x5c4f180):
            raise AssertionError()
        method, = c.demangle([ref.name])
        if not ('Expected' in method and 'fmt' in method):
            raise AssertionError()
        return dict(method=method, target=hex(t.rel[dest+24]))
    if not (slot == 0):
        raise AssertionError()
    length, = struct.unpack_from('<Q', buf, 8)
    j, start, _ = obj.referent(ref, add)
    source = obj.bytes(j)[start:start+length]
    target_length, = struct.unpack('<Q', t.read(dest+8, 8))
    actual = t.read(t.rel[dest], target_length)
    if dest == DESC:
        if not (source == actual == b'struct QuestionSpec with 5 elements'):
            raise AssertionError()
        return actual.decode()
    if not (dest == LOCATION and buf[16:] == t.read(dest+16, 8) == struct.pack('<II', 1096, 17)):
        raise AssertionError()
    if not (source.endswith(b'/src/de/value.rs') and actual.endswith(b'/src/de/value.rs')):
        raise AssertionError()
    if not (target_length == 64):
        raise AssertionError()
    return dict(file_suffix='src/de/value.rs', line=1096, column=17,
                target_length=target_length, same_path=(source == actual), target_path_hash=digest(actual))


def load(base, mode):
    defs, funcs, entries = {}, {}, []
    for path in sorted((base/('question-'+mode)).glob('qs.qs.*.rcgu.o')):
        obj = c.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            funcs.setdefault(fn[0], []).append(fn)
            if '12QuestionSpec' in fn[0] and 'visit_seq' in fn[0] and '__Visitor' in fn[0]:
                symbol, = c.demangle([fn[0]])
                if 'SeqDeserializer<' in symbol and 'Copied<' in symbol:
                    entries.append((obj, fn, digest(path.read_bytes()), symbol))
    entry, = entries
    return entry, defs, funcs


def compare(t, target, frame, base):
    (obj, fn, obj_hash, symbol), defs, funcs = load(base, 'full')
    (_, control, _, other), _, _ = load(base, 'control')
    if not (symbol == other and 'rmp_serde::decode::Error' in symbol and 'Iter<u8>' in symbol):
        raise AssertionError()
    if not (len(control[1]) == 1128):
        raise AssertionError()
    body, code, rel = fn[1], target.body(START), c.rows_for(fn)
    if not (len(body) == len(code) == frame['end'] - START == 1359):
        raise AssertionError()
    stats = c.byte_progress.compare(body, code, rel)
    if not (stats['relocation_qualified'] and not c.operand_check(t, obj, fn, START)[1]):
        raise AssertionError()
    names, helpers, constants = [], {}, {}
    for r, (_, k, sym, add), dest in zip(rel, fn[2], FIELDS, strict=True):
        if not (add == -4 and k in (2, 4, 9)):
            raise AssertionError()
        r.pop('symbol')
        if k == 2:
            record = data(t, defs, obj, sym, dest)
            if not (constants.setdefault(hex(dest), record) == record):
                raise AssertionError()
            names.append('data')
            continue
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(name)
        if dest == 0x63f0a50:
            if not (k == 4 and name == target.plt_import(dest) == '_Unwind_Resume'):
                raise AssertionError()
            continue
        if not ((k == 9) == (dest in GOT)):
            raise AssertionError()
        va = GOT.get(dest, dest)
        if not (va in t.fde and (k != 9 or t.rel[dest] == va)):
            raise AssertionError()
        if name in funcs and hex(va) not in helpers:
            if isinstance(sym['st_shndx'], int):
                helper, = [f for f in obj.funcs if f[3] == sym['st_shndx'] and f[4] == sym['st_value']]
            else:
                helper, = funcs[name]
            src, actual = helper[1], target.body(va)
            info = dict(compiled=len(src), target=len(actual), compiled_sha256=digest(src),
                        target_sha256=digest(actual))
            if len(src) == len(actual):
                metrics = c.byte_progress.compare(src, actual, c.rows_for(helper))
                info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'])
            helpers[hex(va)] = info
            print('helper', hex(va), len(src), len(actual), info.get('qualified'), info.get('raw'))
    names = c.demangle(names)
    print('data', constants)
    for va in (0x2f7fe90, 0x3809440, 0x3c04a20, 0x380b2a0, 0x3804120, 0x392e0b0):
        if not (helpers[hex(va)]['qualified']):
            raise AssertionError()
    if not (names[3] == names[4] and 'String' in names[3]):
        raise AssertionError()
    if not ('Outcome' in names[5] and 'BTreeSet' in names[6] and 'SettledOutcome' in names[7]):
        raise AssertionError()
    if not (names[2] == names[10] == names[13] == names[16] and 'invalid_length' in names[2]):
        raise AssertionError()
    if not ('dying_next' in names[19] and 'Drop' in names[28]):
        raise AssertionError()
    if not (names[21] == names[23] == names[25] == names[27] and 'add_overflow' in names[21]):
        raise AssertionError()
    if not (names[17] == names[18] == names[30] == names[31] == '_rjem_sdallocx'):
        raise AssertionError()
    if not ('panic_in_cleanup' in names[29]):
        raise AssertionError()

    def valid(buf):
        if len(buf) != len(body):
            return False
        addresses = [START+r['offset']+4+struct.unpack_from('<i', buf, r['offset'])[0] for r in rel]
        return addresses == FIELDS and c.byte_progress.compare(body, buf, rel)['relocation_qualified']

    if not (valid(code) and not valid(code[:-1]) and not valid(code+b'\0')):
        raise AssertionError()
    if not (not valid(t.read(START+1, len(code)))):
        raise AssertionError()
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        if not (not valid(changed)):
            raise AssertionError()
    for i, other in [(0, 1), (3, 5), (6, 7), (7, 6), (19, 28)]:
        changed = bytearray(code)
        off = rel[i]['offset']
        struct.pack_into('<i', changed, off, FIELDS[other]-START-off-4)
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        if not (not valid(changed)):
            raise AssertionError()
        print('rejected', hex(START+off), hex(FIELDS[other]))
    table = unwind(t, frame, obj, fn)
    print(hex(START), hex(frame['fde']), obj_hash, len(body), stats['raw_equal_bytes'],
          stats['equal_non_relocation_bytes'], len(rel), len(table)//2, 'control', len(control[1]))
    row = dict(start=START, end=frame['end'], offset=0, component='exchange', dependency=None,
               symbol='MessagePack copied byte sequence (model) ' + symbol, object_sha256=obj_hash,
               body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
               destinations=list(map(hex, FIELDS)), got={hex(k): hex(v) for k, v in GOT.items()},
               names=names, helper_checks=helpers, constants=constants, exception_table=table,
               **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               control_bytes=len(control[1]), control_sha256=digest(control[1]),
               raw_equal_bytes=stats['raw_equal_bytes'], windows=[row])
    return body, json.dumps(doc, indent=2).encode() + b'\n'


def main():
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
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == START]
    if not (cies[frame['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    caller = 0x30b07c0
    if not ((0x30b185d, 5, 'call', hex(START)) in md.disasm_lite(target.body(caller), caller)):
        raise AssertionError()
    print(hex(caller), 'calls', hex(START), 'at 0x30b185d')
    parent = list(md.disasm_lite(target.body(caller), caller))
    for site in (0x30b09cd, 0x30b1909, 0x30b2054, 0x30b207e):
        if not (any(a == site and n == 7 and m == 'lea' and 'rip' in op for a, n, m, op in parent)):
            raise AssertionError()
        if not (site+7+struct.unpack('<i', t.read(site+3, 4))[0] == DESC):
            raise AssertionError()
        print(hex(site), 'references', hex(DESC))
    if not ((0x30b2038, 5, 'call', '0x3c04a00') in parent):
        raise AssertionError()
    if not ((0x30b212a, 5, 'call', '0x392e0b0') in parent):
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


if __name__ == '__main__':
    main()
