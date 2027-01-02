"""RE-010 #3919, borrowed Locus counters and Stamp call boundary on #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-010-i3919-exchange-locus-sinks").resolve()
# The sibling packet checks Stamp against two FDEs and every original operand.
spec = importlib.util.spec_from_file_location('sinks', BASE / 'replay.py')
sinks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sinks)
census, unwind, require, sha = sinks.census, sinks.unwind, sinks.require, sinks.sha
PATTERN = 'counters/borrow.borrow*.rcgu.o'
GROUP = [0x2458c30, 0x3d31a60, 0x4e0bb40]
TIME = [0x24595d0, 0x4e0dbf0]
KEYS = [
    (0x5ed339, 0x5ed338, 0x5ed599, 0x5ed2d8, 0x5ed491),
    (0x7b9b60, 0x7b9b41, 0x7b9af8, 0x7ba759, 0x7b9af7),
    (0x916818, 0x9160e0, 0x9166b7, 0x9167a2, 0x9160e4),
]


PARENTS = [0x2418800, 0x4d95850]
OUTER_KEYS = [
    (0x5ed220, 0x5ed596, 0x5ed491, 0x5ed597, 0x5ed598, 0x5ed2e5, 0x5ed599, 0x5ed338, 0x5ed339),
    (0x9166ba, 0x916814, 0x9160e4, 0x916815, 0x916816, 0x916817, 0x9166b7, 0x9160e0, 0x916818),
]


def writer_operands(i):
    stamp, _, deps = sinks.BORROW['BorrowedClock'][i]
    yield 'write_map_len', deps[0]
    yield 'write_array_len', deps[1]
    for letter, addr in zip('pmlLMbcst', OUTER_KEYS[i], strict=True):
        yield letter, addr
        if letter in 'Mbc':
            yield 'serialize_field', GROUP[2*i]
        elif letter == 't':
            yield 'nested', TIME[i]
        else:
            yield 'write_str', deps[3]
            yield ('Stamp', stamp) if letter == 's' else ('write_uint', deps[4])


def writer(directory, image, variant='record'):
    funcs = {}
    for path in sorted(directory.glob(variant + '/borrow.borrow*.rcgu.o')):
        obj = census.Obj(path)
        for fn in obj.funcs:
            funcs[fn[0]] = (path, obj, fn)
    (path, obj, (name, body, refs, section, pos)), = [
        v for k, v in funcs.items() if '5locus5write17h' in k]
    frame = unwind.Object(path.read_bytes()).frame(section, pos)
    require(frame and frame['range'] == len(body) and frame['lsda'] is None, 'writer frame')
    rows, helpers = [], {}
    for (role, dest), (x, typ, sym, add) in zip(writer_operands(0), refs, strict=True):
        label = sym.name or obj.sections[sym['st_shndx']].name
        require(add == -4 and body[x:x+4] == bytes(4), 'writer relocation')
        if len(role) == 1:
            j, off, size = obj.referent(sym, add+4)
            data = obj.bytes(j)
            require(typ == 2 and data[off:off+(size or len(data))] == role.encode(), 'outer key')
        else:
            require(typ == 4 and body[x-1] == 0xe8 and role in label, 'writer call')
            symbol = label.removeprefix('.text.')
            _, _, fn = funcs[symbol]
            size = image.fdes[dest]['end'] - dest
            raw = image.body(dest, size)
            skip = {a+j for a, *_ in fn[2] for j in range(4)}
            diff = [j for j, (u, v) in enumerate(zip(fn[1], raw))
                    if u != v and j not in skip] if len(fn[1]) == size else None
            entry = dict(symbol=symbol, source_sha256=sha(fn[1]), target_sha256=sha(raw),
                         source_length=len(fn[1]), target_length=size, target=dest,
                         relocations=census.rows_for(fn), differences=diff)
            require(helpers.setdefault(role, entry) == entry, 'shared symbol')
        rows.append(dict(offset=x, type=typ, addend=add, role=role, symbol=label))
    return (name, body, rows, frame), helpers


def operands(group, i):
    if group is None:
        yield from writer_operands(i)
        return
    kind = 'BorrowedNewtype' if group and i == 1 else 'BorrowedClock'
    n = int(i == 2) if group else i
    stamp, _, deps = sinks.BORROW[kind][n]
    name, uint = deps[3:5]
    yield 'write_str', name
    if group:
        yield 'write_map_len', deps[0]
        yield 'write_array_len', deps[1]
        for letter, addr in zip('tscul', KEYS[i], strict=True):
            yield letter, addr
            yield 'write_str', name
            yield 'write_uint', uint
    else:
        yield 'Stamp', stamp


def read(directory):
    sinks.PATTERNS['BorrowedClock'] = PATTERN
    stamp = sinks.extract(directory, 'BorrowedClock')
    funcs = {}
    for path in sorted(directory.glob(PATTERN)):
        obj = census.Obj(path)
        for fn in obj.funcs:
            funcs[fn[0]] = (path, obj, fn)
    shared = {row['role']: row['symbol'].removeprefix('.text.') for row in stamp[2]}
    fields = {}
    for path, obj, (name, body, refs, section, pos) in funcs.values():
        if 'Compound' not in name or '$GT$15serialize_field17h' not in name:
            continue
        group = len(body) == 622
        rows = []
        for (role, dest), (at, typ, sym, add) in zip(operands(group, 0), refs, strict=True):
            require(add == -4 and body[at:at+4] == bytes(4), 'addend or placeholder')
            label = sym.name or obj.sections[sym['st_shndx']].name
            if len(role) == 1:
                j, off, size = obj.referent(sym, add+4)
                data = obj.bytes(j)
                require(typ == 2 and data[off:off+(size or len(data))] == role.encode(), 'wrong key')
            else:
                tail = role == 'Stamp'
                require(typ == 4 and role in label and body[at-1] == (0xe9 if tail else 0xe8), 'branch')
                if tail:
                    require(label == stamp[0], 'stamp symbol')
                else:
                    require(label.removeprefix('.text.') == shared[role], 'shared helper')
            rows.append(dict(offset=at, type=typ, addend=add, role=role, symbol=label))
        frame = unwind.Object(path.read_bytes()).frame(section, pos)
        require(frame and frame['range'] == len(body) and frame['lsda'] is None, 'object FDE')
        require(group not in fields, 'ambiguous')
        fields[group] = (name, body, rows, frame)
    (_, origin, parent), = [v for name, v in funcs.items() if 'AbstractionCounters$GT$9serialize' in name]
    labels = [(sym.name or origin.sections[sym['st_shndx']].name).removeprefix('.text.')
              for _, typ, sym, _ in parent[2] if typ == 4]
    calls = [label for label in labels if 'serialize_field' in label]
    require(calls == [fields[True][0]]*3 + [fields[False][0]]*2, 'group calls')
    return fields, stamp, (len(parent[1]), sha(parent[1]))


def compare(image, source, group, offset):
    name, body, rows, frame = source
    masks = [{k: row[k] for k in ('offset', 'type', 'addend')} for row in rows]
    skip = [(r['offset'], 4) for r in rows]
    hits = sorted(a for a, f in image.fdes.items() if f['end']-a == len(body)
                  and unwind.same_code(body, skip, image.body(a, len(body))))
    require(hits == (PARENTS if group is None else GROUP if group else TIME), 'copy census')
    copies = []
    for i, start in enumerate(hits):
        actual = image.frame(start)
        require(unwind.cause(frame, actual) == 'equal', 'frame')
        raw = image.body(start, len(body))
        result = census.byte_progress.compare(body, raw, masks)
        require(result['relocation_qualified'], 'outside operand mismatch')
        placed = bytearray(body)
        bindings = []
        for (role, dest), row in zip(operands(group, i), rows, strict=True):
            x = row['offset']
            if len(role) == 1:
                require(image.data[image._offset('.rodata', dest)] == ord(role), 'target key')
                end = dest+1
            else:
                end = image.fdes[dest]['end']
            disp = dest - (start+x+4)
            struct.pack_into('<i', placed, x, disp)
            require(struct.pack('<i', disp+1) != raw[x:x+4], 'shifted destination')
            bindings.append([x, dest, end])
        require(placed == raw and placed[:-1] != raw and placed+b'\0' != raw, 'placement or extent')
        for j in range(len(body)):
            placed[j] ^= 1
            require(placed != raw, 'bit flip')
            placed[j] ^= 1
        copies.append(dict(start=start, target_body_sha256=sha(raw), bindings=bindings,
                           raw_equal_bytes=result['raw_equal_bytes'], cie=actual['cie_va'],
                           fde=actual['fde'], record=image._record_bytes(actual['fde']).hex()))
        print(hex(start), len(body), 'raw', result['raw_equal_bytes'], 'outside operands',
              len(body)-len(rows)*4, 'frame equal', [hex(v) for _, v, _ in bindings])
    label = 'LiquidationCounters' if group else 'Stamp'
    title = f'rmp-serde Compound serialize_field for Locus {label} (borrowed Vec)'
    if group is None:
        title = 'Locus ctr.ac AbstractionCounters writer (borrowed Vec)'
    return dict(start=hits[0], end=hits[0]+len(body), offset=offset,
                component='exchange', dependency=None if group is None else 'vendored-crates', body_sha256=sha(body),
                target_body_sha256=copies[0]['target_body_sha256'], raw_equal_bytes=copies[0]['raw_equal_bytes'],
                symbol=title, compiled=name,
                operands=rows, relocations=masks, copies=copies, cie=frame['cie'].hex(), cfa=frame['cfa'].hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.builds[0].resolve() != args.builds[1].resolve(), 'distinct builds')
    image = unwind.load_target()
    require(sha(image.data) == sinks.SHA, 'digest')
    print(HERE.name, sinks.SHA)
    first, second = map(read, args.builds)
    require(first == second, 'build drift')
    fields, stamp, parent = first
    evidence = sinks.compare(image, stamp, 'BorrowedClock', 0)
    old = json.loads((BASE/'census.json').read_text())['windows'][0]
    for prev, new in zip(old['copies'], evidence['copies'], strict=True):
        require(prev['unwind'] == 'padding' and new['unwind'] == 'equal', 'stamp unwind')
        require({**prev, 'unwind': 'equal'} == new, 'stamp operands')
    for key in ('body_sha256', 'relocations'):
        require(evidence[key] == old[key], 'tail dependency ' + key)
    forward = image.body(0x2b70aa0, image.frame(0x2b70aa0)['range'])
    jumps = [pc for pc, _, op, arg in Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(forward, 0x2b70aa0)
             if op == 'jmp' and arg == '0x2c6de30']
    require(jumps == [0x2b70adc], 'ctr tail jump')
    chain = [[0x2b70aa0, jumps[0], 0x2c6de30]] + sinks.edges(image, (0x2c6de30, 0x2418800))
    root = 0x2418800
    extent = image.fdes[root]['end'] - root
    raw = image.body(root, extent)
    calls = [(pc, int(arg, 16)) for pc, _, op, arg in
             Cs(CS_ARCH_X86, CS_MODE_64).disasm_lite(raw, root)
             if op == 'call' and arg in ('0x2458c30', '0x24595d0', '0x27568f0')]
    require(calls == [(0x2418b1c, GROUP[0]), (0x2418b53, GROUP[0]), (0x2418b8d, GROUP[0]),
                      (0x2418be3, 0x27568f0), (0x2418c1b, TIME[0])], 'parent calls')
    require(parent[0] == 1099 and extent == 1215, 'parent negative control')
    print('derived parent mismatch', parent[0], extent, [hex(pc) for pc, _ in calls])
    primary, replica = [writer(directory, image) for directory in args.builds]
    require(primary == replica, 'outer build drift')
    outer, dependencies = primary
    controls = {}
    for variant in ('transparent', 'scalar'):
        left, right = [writer(directory, image, variant) for directory in args.builds]
        require(left == right, 'control drift')
        _, body, rows, _ = left[0]
        require(len(body) == extent, 'control length')
        mask = {row['offset']+j for row in rows for j in range(4)}
        differences = [j for j, (x, y) in enumerate(zip(body, raw)) if j not in mask and x != y]
        want = [] if variant == 'transparent' else [459, 460, 542, 543, 620, 621, 696, 697]
        require(differences == want, 'counter type control')
        controls[variant] = dict(sha256=sha(body), differences=differences,
                                 offsets=[r['offset'] for r in rows])
        print(variant, 'differences outside operands', differences)
    for role, item in dependencies.items():
        print('outer build', role, item['source_length'], item['target_length'],
              'differences at equal length', item['differences'])
    require(dependencies['nested']['source_sha256'] == sha(fields[False][1]), 'nested specialization')
    pool, windows = bytearray(outer[1]), [compare(image, outer, None, 0)]
    for group in (True, False):
        windows.append(compare(image, fields[group], group, len(pool)))
        pool += fields[group][1]
    a, b = [sinks.dependencies(image, directory, 'BorrowedClock', stamp[2]) for directory in args.builds]
    require(a == b, 'helper drift')
    for role, helper in a.items():
        print(role, hex(helper['target']), helper['source_bytes'], helper['target_bytes'],
              'equal outside fields', helper['equal_outside_fields'])
    doc = dict(target_sha256=sinks.SHA, windows=windows, windows_total=len(windows),
               bytes_total=len(pool), raw_equal_bytes=sum(w['raw_equal_bytes'] for w in windows),
               parent=dict(start=root, end=root+extent, source=parent, target_sha256=sha(raw),
                           callers=chain, calls=calls), stamp=evidence, helpers=a, outer_helpers=dependencies, controls=controls)
    for file, data in [('census.json', (json.dumps(doc, indent=1)+'\n').encode()), ('bodies.bin', pool)]:
        if args.write:
            (HERE / file).write_bytes(data)
        require((HERE / file).read_bytes() == data, 'drift ' + file)
    print('two builds agree, three representatives', len(pool), 'raw', doc['raw_equal_bytes'],
          'single-byte controls', sum(len(w['copies'])*(w['end']-w['start']) for w in windows),
          'four unregistered copies')
    census.HERE = HERE
    census.verify()
    if args.register:
        census.register()


if __name__ == '__main__':
    main()
