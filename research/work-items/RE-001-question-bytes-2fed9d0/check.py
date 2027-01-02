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
    assert off == 0
    buf = obj.bytes(i)
    (slot, (kind, ref, add)), = obj.relocs[i].items()
    assert kind == 1
    if dest == VTABLE:
        assert slot == 24 and add == 0 and buf == t.read(dest, 32)
        assert t.rel[dest+24] == 0x5c4f180
        method, = c.demangle([ref.name])
        assert 'Expected' in method and 'fmt' in method
        return dict(method=method, target=hex(t.rel[dest+24]))
    assert slot == 0
    length, = struct.unpack_from('<Q', buf, 8)
    j, start, _ = obj.referent(ref, add)
    source = obj.bytes(j)[start:start+length]
    target_length, = struct.unpack('<Q', t.read(dest+8, 8))
    actual = t.read(t.rel[dest], target_length)
    if dest == DESC:
        assert source == actual == b'struct QuestionSpec with 5 elements'
        return actual.decode()
    assert dest == LOCATION and buf[16:] == t.read(dest+16, 8) == struct.pack('<II', 1096, 17)
    assert source.endswith(b'/src/de/value.rs') and actual.endswith(b'/src/de/value.rs')
    assert target_length == 64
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
    assert symbol == other and 'rmp_serde::decode::Error' in symbol and 'Iter<u8>' in symbol
    assert len(control[1]) == 1128
    body, code, rel = fn[1], target.body(START), c.rows_for(fn)
    assert len(body) == len(code) == frame['end'] - START == 1359
    stats = c.byte_progress.compare(body, code, rel)
    assert stats['relocation_qualified'] and not c.operand_check(t, obj, fn, START)[1]
    names, helpers, constants = [], {}, {}
    for r, (_, k, sym, add), dest in zip(rel, fn[2], FIELDS, strict=True):
        assert add == -4 and k in (2, 4, 9)
        r.pop('symbol')
        if k == 2:
            record = data(t, defs, obj, sym, dest)
            assert constants.setdefault(hex(dest), record) == record
            names.append('data')
            continue
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(name)
        if dest == 0x63f0a50:
            assert k == 4 and name == target.plt_import(dest) == '_Unwind_Resume'
            continue
        assert (k == 9) == (dest in GOT)
        va = GOT.get(dest, dest)
        assert va in t.fde and (k != 9 or t.rel[dest] == va)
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
        assert helpers[hex(va)]['qualified']
    assert names[3] == names[4] and 'String' in names[3]
    assert 'Outcome' in names[5] and 'BTreeSet' in names[6] and 'SettledOutcome' in names[7]
    assert names[2] == names[10] == names[13] == names[16] and 'invalid_length' in names[2]
    assert 'dying_next' in names[19] and 'Drop' in names[28]
    assert names[21] == names[23] == names[25] == names[27] and 'add_overflow' in names[21]
    assert names[17] == names[18] == names[30] == names[31] == '_rjem_sdallocx'
    assert 'panic_in_cleanup' in names[29]

    def valid(buf):
        if len(buf) != len(body):
            return False
        addresses = [START+r['offset']+4+struct.unpack_from('<i', buf, r['offset'])[0] for r in rel]
        return addresses == FIELDS and c.byte_progress.compare(body, buf, rel)['relocation_qualified']

    assert valid(code) and not valid(code[:-1]) and not valid(code+b'\0')
    assert not valid(t.read(START+1, len(code)))
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        assert not valid(changed)
    for i, other in [(0, 1), (3, 5), (6, 7), (7, 6), (19, 28)]:
        changed = bytearray(code)
        off = rel[i]['offset']
        struct.pack_into('<i', changed, off, FIELDS[other]-START-off-4)
        assert c.byte_progress.compare(body, changed, rel)['relocation_qualified']
        assert not valid(changed)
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
    return body, json.dumps(doc, indent=2, sort_keys=True).encode() + b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.dirs[0].resolve() != args.dirs[1].resolve()
    t, target = c.Target(), rebuild.Target()
    assert digest(t.raw) == c.SHA
    print('node115', c.SHA, 'capstone', capstone.__version__)
    cies, frames = eh_frame_records(t.raw)
    frame, = [f for f in frames if f['start'] == START]
    assert cies[frame['cie']]['personality_slot'] == 0x64efa28
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    caller = 0x30b07c0
    assert (0x30b185d, 5, 'call', hex(START)) in md.disasm_lite(target.body(caller), caller)
    print(hex(caller), 'calls', hex(START), 'at 0x30b185d')
    parent = list(md.disasm_lite(target.body(caller), caller))
    for site in (0x30b09cd, 0x30b1909, 0x30b2054, 0x30b207e):
        assert any(a == site and n == 7 and m == 'lea' and 'rip' in op for a, n, m, op in parent)
        assert site+7+struct.unpack('<i', t.read(site+3, 4))[0] == DESC
        print(hex(site), 'references', hex(DESC))
    assert (0x30b2038, 5, 'call', '0x3c04a00') in parent
    assert (0x30b212a, 5, 'call', '0x392e0b0') in parent
    first, second = [compare(t, target, frame, d) for d in args.dirs]
    assert first == second
    for name, blob in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(blob)
        assert (HERE/name).read_bytes() == blob
        print(name, digest(blob))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
