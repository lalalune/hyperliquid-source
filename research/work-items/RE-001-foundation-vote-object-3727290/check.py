"""RE-001. Verify the object arm of the validator action L1Map reader."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'RE-001-node115-foundation-json-validator-action-rows'
seq = runpy.run_path(str(SOURCE / 'replay.py'))
c, digest = seq['census'], seq['digest']
START = 0x3727290
KEY = 'ValidatorL1VoteAction'
VALUE = 'ActionTracker'
FIELDS = [
    0x64df508, 0x3f479f0, 0x4730180, 0x3f49d00, 0x64e6888,
    0x3cb9810, 0x36dfda0, 0x3da4490, 0x64df4a0, 0x79dce8,
    0x46f3240, 0x64df4a0, 0x63f0a50, 0x36d05d0, 0x64df4c0,
    0x36dfda0, 0x64df4c0, 0x36d25d0, 0x63f0a50, 0x64df4c0,
]
GOT = {0x64e6888: 0x43bd0f0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


def check_body(t, target, frame, directory):
    entries, funcs, tables, defs = [], {}, [], {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = c.Obj(path)
        tables.extend(seq['tags'](t, obj))
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            funcs.setdefault(fn[0], []).append(fn)
            if all(s in fn[0] for s in ('4Rows', KEY, VALUE, 'serde_json', 'visit_map')):
                entries.append((obj, fn, digest(path.read_bytes())))
    if not (tables == ['DQCPGOE']):
        raise AssertionError()
    (obj, fn, obj_hash), = entries
    symbol, = c.demangle([fn[0]])
    if not (symbol.startswith('<row_reads::Rows<') and 'StrRead' in symbol):
        raise AssertionError()
    body, code, rel = fn[1], target.body(START), c.rows_for(fn)
    if not (len(body) == len(code) == frame['end'] - START == 806):
        raise AssertionError()
    stats = c.byte_progress.compare(body, code, rel)
    if not (stats['relocation_qualified'] and not c.operand_check(t, obj, fn, START)[1]):
        raise AssertionError()
    names, helpers = [], {}
    for r, (_, k, sym, add), dest in zip(rel, fn[2], FIELDS, strict=True):
        if not (add == -4 and k in (2, 4, 9)):
            raise AssertionError()
        r.pop('symbol')
        if k == 2:
            names.append(seq['check_constant'](t, defs, obj, sym, dest))
            continue
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(name)
        if dest == 0x64df508:
            if not (k == 9 and name == target.imports[dest] == 'memcpy'):
                raise AssertionError()
            continue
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
                helper, = [x for x in obj.funcs if x[3] == sym['st_shndx'] and x[4] == sym['st_value']]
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
    for i, words in enumerate([
        ('memcpy',), ('has_next_key',), ('deserialize_enum', KEY), ('next_value_seed', VALUE),
        ('grow_one', KEY, VALUE), ('from_unique_rows', KEY, VALUE), ('drop_in_place', KEY),
        ('Drop>::drop', KEY, VALUE), ('_rjem_sdallocx',), ('duplicate key',), ('custom',),
        ('_rjem_sdallocx',), ('_Unwind_Resume',), ('drop_in_place::<(', KEY, VALUE),
        ('panic_in_cleanup',), ('drop_in_place', KEY), ('panic_in_cleanup',),
        ('drop_in_place', 'Vec<(', KEY, VALUE), ('_Unwind_Resume',), ('panic_in_cleanup',),
    ]):
        if not (all(word in names[i] for word in words)):
            raise AssertionError(names[i])
    if not (names[6] == names[15] and VALUE not in names[6]):
        raise AssertionError()
    for va in (0x3f479f0, 0x4730180, 0x3f49d00, 0x36dfda0, 0x43bd0f0, 0x3da4490, 0x3cb9810, 0x46f3240, 0x36d05d0, 0x36d25d0):
        if not (helpers[hex(va)]['qualified']):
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
    for i, other in [(2, 3), (3, 2), (6, 13), (7, 17), (15, 17)]:
        changed = bytearray(code)
        off = rel[i]['offset']
        struct.pack_into('<i', changed, off, FIELDS[other]-START-off-4)
        if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
            raise AssertionError()
        if not (not valid(changed)):
            raise AssertionError()
        print('rejected', hex(START+off), hex(FIELDS[other]))
    table = seq['unwind'](t, frame, obj, fn)
    print(hex(START), hex(frame['fde']), obj_hash, len(body), stats['raw_equal_bytes'],
          stats['equal_non_relocation_bytes'], len(rel), len(table)//2, tables[0])
    row = dict(start=START, end=frame['end'], offset=0, component='foundation', dependency=None,
               symbol='JSON L1Map validator action object (model) ' + symbol, object_sha256=obj_hash,
               body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
               destinations=list(map(hex, FIELDS)), got={hex(k):hex(v) for k,v in GOT.items()},
               names=names, helper_checks=helpers, exception_table=table,
               **{k: frame[k] for k in ('cie', 'fde', 'lsda')}, **stats)
    doc = dict(target_sha256=c.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=stats['raw_equal_bytes'], windows=[row])
    return body, json.dumps(doc, indent=2).encode() + b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), seq['rebuild'].Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print('node115', c.SHA, 'capstone', capstone.__version__)
    seq['edges'](t, target)
    cies, frames = seq['eh_frame_records'](t.raw)
    frame, = [f for f in frames if f['start'] == START]
    if not (cies[frame['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {a: (m, op) for a, _, m, op in md.disasm_lite(target.body(START), START)}
    for a, m, op in [
        (0x3727300, 'imul', 'rdi, r14, 0x130'), (0x3727341, 'jne', '0x372746a'),
        (0x3727363, 'je', '0x37274d0'), (0x37273a5, 'je', '0x37274be'),
        (0x37274cb, 'call', '0x36dfda0'), (0x37274a5, 'je', '0x3727522'),
        (0x3727576, 'call', '0x36d05d0'), (0x372758e, 'call', '0x36dfda0'),
        (0x37275a3, 'call', '0x36d25d0'),
    ]:
        if not (ins[a] == (m, op)):
            raise AssertionError()
        print(hex(a), m, op)
    first, second = [check_body(t, target, frame, d) for d in args.dirs]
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
