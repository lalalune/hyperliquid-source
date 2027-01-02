"""RE-001. Check the Proposal JSON object arm and distinguish its two 219-byte drops."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

HERE = Path(__file__).resolve().parent
SOURCE = Path('research/work-items/RE-001-node115-foundation-json-signer-proposal')
seq = runpy.run_path(str(SOURCE / 'replay.py'))
c, digest = seq['census'], seq['digest']
START = 0x372d060
FIELDS = [
    0x64df508, 0x3f479f0, 0x41fa740, 0x3f48c80, 0x64e68b0, 0x3d95770,
    0x64df4a0, 0x3cba660, 0x79dce8, 0x46f3240, 0x36dc730, 0x64df4c0,
    0x3d95770, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x36cee50, 0x63f0a50, 0x64df4c0,
]
GOT = {0x64e68b0: 0x43bc8a0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


def check_helper(obj, functions, target, name, sym, dest):
    if isinstance(sym['st_shndx'], int):
        helper, = [f for f in obj.funcs if f[3] == sym['st_shndx'] and f[4] == sym['st_value']]
    else:
        helper, = functions[name]
    body, actual, rel = helper[1], target.body(dest), c.rows_for(helper)
    info = dict(compiled=len(body), target=len(actual), compiled_sha256=digest(body),
                target_sha256=digest(actual))
    if len(body) == len(actual):
        metrics = c.byte_progress.compare(body, actual, rel)
        info.update(qualified=metrics['relocation_qualified'], raw=metrics['raw_equal_bytes'],
                    equal_outside_fields=metrics['equal_non_relocation_bytes'])
    print('helper', hex(dest), len(body), len(actual), info.get('qualified'), info.get('raw'))
    if dest in (0x36dc730, 0x3d95770):
        if not (len(body) == len(actual) == 219 and info['qualified']):
            raise AssertionError()
        peer = 0x36dc730 if dest == 0x3d95770 else 0x3d95770
        cross = c.byte_progress.compare(body, target.body(peer), rel)
        print('cross', hex(peer), cross['equal_non_relocation_bytes'], cross['non_relocation_bytes'])
        info['cross_equal'] = cross['equal_non_relocation_bytes']
        info['cross_qualified'] = cross['relocation_qualified']
        if not (not info['cross_qualified'] and info['cross_equal'] == 52):
            raise AssertionError()
        info['calls'] = [hex(dest+r['offset']+4+struct.unpack_from('<i', actual, r['offset'])[0])
                         for r in rel]
    return info


def compare(t, target, frame, directory):
    entries, functions, defs = [], {}, {}
    deps = directory / 'x86_64-unknown-linux-gnu/release/deps'
    for path in sorted(deps.glob('row_reads-*.row_reads.*.rcgu.o')):
        obj = c.Obj(path)
        for sym in obj.st.iter_symbols():
            if sym.name.startswith('anon.') and isinstance(sym['st_shndx'], int):
                defs[sym.name] = obj, sym
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append(fn)
            if all(s in fn[0] for s in ('4Rows', 'L1TxHash', 'Proposal', 'serde_json', 'visit_map')):
                entries.append((obj, fn, digest(path.read_bytes())))
    (obj, fn, obj_hash), = entries
    symbol, = c.demangle([fn[0]])
    if not (symbol.startswith('<row_reads::Rows<') and 'StrRead' in symbol):
        raise AssertionError()
    body, code, rel = fn[1], target.body(START), c.rows_for(fn)
    if not (len(body) == len(code) == frame['end'] - START == 910):
        raise AssertionError()
    stats = c.byte_progress.compare(body, code, rel)
    if not (stats['relocation_qualified'] and not c.operand_check(t, obj, fn, START)[1]):
        raise AssertionError()
    names, helpers = [], {}
    for r, (_, kind, sym, add), dest in zip(rel, fn[2], FIELDS, strict=True):
        if not (add == -4 and kind in (2, 4, 9)):
            raise AssertionError()
        r.pop('symbol')
        if kind == 2:
            names.append(seq['check_constant'](t, defs, obj, sym, dest))
            continue
        name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        names.append(name)
        if dest == 0x64df508:
            if not (kind == 9 and name == target.imports[dest] == 'memcpy'):
                raise AssertionError()
            continue
        if dest == 0x63f0a50:
            if not (kind == 4 and name == target.plt_import(dest) == '_Unwind_Resume'):
                raise AssertionError()
            continue
        if not ((kind == 9) == (dest in GOT)):
            raise AssertionError()
        va = GOT.get(dest, dest)
        if not (va in t.fde and (kind != 9 or t.rel[dest] == va)):
            raise AssertionError()
        if name in functions and hex(va) not in helpers:
            helpers[hex(va)] = check_helper(obj, functions, target, name, sym, va)
    names = c.demangle(names)
    for i, token in enumerate([
        'memcpy', 'has_next_key', 'Hash32', 'next_value_seed', 'grow_one', 'drop_in_place::<(',
        '_rjem_sdallocx', 'from_unique_rows', 'duplicate key', 'custom', 'drop_in_place',
        'panic_in_cleanup', 'drop_in_place::<(', '_rjem_sdallocx', '_Unwind_Resume',
        'panic_in_cleanup', 'Vec<(', '_Unwind_Resume', 'panic_in_cleanup',
    ]):
        if not (token in names[i]):
            raise AssertionError(names[i])
    if not ('MapKey' in names[2] and 'Proposal' in names[3]):
        raise AssertionError()
    if not (names[5] == names[12] and 'Proposal' in names[10] and 'L1TxHash' not in names[10]):
        raise AssertionError()
    for va in (0x3f479f0, 0x41fa740, 0x3f48c80, 0x3d95770, 0x46f3240, 0x36dc730, 0x36cee50):
        if not (helpers[hex(va)]['qualified']):
            raise AssertionError()
    if not (helpers['0x3d95770']['calls'] == helpers['0x36dc730']['calls'] == [
        '0x64df4a0', '0x64df4a0', '0x64df4a0', '0x3908d80']):
        raise AssertionError()
    for i in (4, 5, 7, 16):
        if not ('L1TxHash' in names[i] and 'Proposal' in names[i]):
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
    for i, other in [(2, 3), (3, 2), (5, 10), (10, 5), (12, 10), (16, 5)]:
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
          stats['equal_non_relocation_bytes'], len(rel), len(table)//2)
    row = dict(start=START, end=frame['end'], offset=0, component='foundation', dependency=None,
               symbol='JSON L1Map proposal object (model) ' + symbol, object_sha256=obj_hash,
               body_sha256=digest(body), target_body_sha256=digest(code), relocations=rel,
               destinations=list(map(hex, FIELDS)), got={hex(k): hex(v) for k, v in GOT.items()},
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
    for a, site, child in [(0x3ca8230, 0x3ca8462, START), (0x3f48c80, 0x3f48d17, 0x4009ad0)]:
        if not ((site, 5, 'call', hex(child)) in md.disasm_lite(target.body(a), a)):
            raise AssertionError()
        print(hex(a), hex(site), 'calls', hex(child))
    ins = {a-START: (m, op) for a, _, m, op in md.disasm_lite(target.body(START), START)}
    for offset, m, op in [
        (0x7d, 'mov', 'edx, 0xa0'), (0xb9, 'jne', '0x372d2da'),
        (0xda, 'mov', 'eax, dword ptr [r14 - 7]'), (0xde, 'mov', 'ecx, dword ptr [r14 - 4]'),
        (0xd4, 'je', '0x372d266'), (0x122, 'je', '0x372d266'),
        (0x250, 'call', '0x3d95770'), (0x2ba, 'je', '0x372d34d'),
        (0x317, 'call', '0x36dc730'), (0x33f, 'call', '0x3d95770'),
    ]:
        if not (ins[offset] == (m, op)):
            raise AssertionError()
        print(hex(START+offset), m, op)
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
