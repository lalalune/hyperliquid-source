"""Compare the long Locus byte visitor, both outlined visitors and vector cleanup."""
import argparse
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, 'research/work-items/RE-010-i3919-exchange-bin-visitors')
from check import SHA, census, find, require, sha, unwind

HERE = Path(__file__).resolve().parent
START = 0x183c570
CTX, CLS, DROP = 0x276aa70, 0x274c940, 0x18a5920
LENGTH, EXPECT, OVERFLOW = 0x641ef40, 0x641ce90, 0x642e2b8
UNEXPECTED, DISPLAY, FORMAT, CUSTOM = 0x64dfed0, 0x2d49fb0, 0x44f07a, 0x18be120
ITEM, FREE, RESUME, PANIC = 0x230f810, 0x64df4a0, 0x63f0a50, 0x64df4c0
DESTS = {
    START: [LENGTH, EXPECT, 0x17fbb40, CTX, LENGTH, EXPECT, CLS, 0x642c518, UNEXPECTED,
            DISPLAY, FORMAT, CUSTOM, LENGTH, EXPECT, 0x17fbb40, ITEM, FREE, OVERFLOW,
            0x64df520, OVERFLOW, 0x64df520, DROP, PANIC, ITEM, FREE, RESUME, PANIC],
    CTX: [0x64395f8, UNEXPECTED, DISPLAY, FORMAT, CUSTOM],
    CLS: [0x643a558, UNEXPECTED, DISPLAY, FORMAT, CUSTOM],
    DROP: [ITEM, FREE, ITEM, FREE, RESUME, PANIC],
}
VISITORS = {
    0x642c518: (0x22f5ba0, 0x7ba9df, b'struct SpotClearinghouse'),
    0x64395f8: (0x2773990, 0x7c8112, b'struct Context'),
    0x643a558: (0x2773c70, 0x7d175b, b'tuple struct Clearinghouses'),
}
GOT = {UNEXPECTED: (0x5c4f380, 'Unexpected'), FREE: (0x635de30, 'sdallocx'),
       PANIC: (0x1680cab, 'panic_in_cleanup'), 0x64df520: (0x1681da0, 'panic_const_add_overflow')}
CALLS = {0x17fbb40: 'invalid_length', CTX: 'Context', CLS: 'Clearinghouses', CUSTOM: 'custom',
         ITEM: 'ClsItem', DROP: 'drop_in_place', RESUME: '_Unwind_Resume'}


def local(o, s):
    i, off, size = o.referent(s, 0)
    require(off == 0 and size in (0, len(o.bytes(i))), 'local extent')
    return i


def edge(o, i, x, kind=1, add=0):
    (off, (k, sym, a)), = o.relocs[i].items()
    require((off, k, a) == (x, kind, add), 'data relocation')
    return sym


def data(o, s, va, units, t):
    if va in (OVERFLOW, FORMAT):
        (o, s), = [(unit, symbol) for unit in units.values() if unit.st
                   for symbol in unit.st.iter_symbols() if symbol.name == s.name and unit.referent(symbol, 0)]
    i = local(o, s)
    buf = o.bytes(i)
    if va == OVERFLOW:
        file = o.bytes(local(o, edge(o, i, 0)))
        n, line, col = struct.unpack_from('<QII', buf, 8)
        require(t.read(va+8, 16) == struct.pack('<QII', 64, line, col) and (line, col) == (1096, 17)
                and file[:n].endswith(b'/src/de/value.rs') and t.read(t.rel[va], 64).endswith(b'/src/de/value.rs'),
                'diagnostic source')
        return [n, 64, line, col]
    require(buf == t.read(va, len(buf)), 'data')
    if va == FORMAT:
        require(len(buf) == 30, 'type format')
    elif va == LENGTH:
        literal = o.bytes(local(o, edge(o, i, 0)))
        require(t.rel[va] == 0x5ca593 and literal == t.read(t.rel[va], 29) == b'struct Locus with 16 elements',
                'length text')
    elif va == EXPECT:
        require(t.rel[va+24] == 0x5c4f180 and 'Expected' in edge(o, i, 24).name, 'length method')
    else:
        pc, key, text = VISITORS[va]
        j = local(o, edge(o, i, 24))
        literal = o.bytes(local(o, edge(o, j, 14, 2, -4)))
        require(t.rel[va+24] == pc and text == literal == t.read(key, len(text)), 'visitor')
        placed = bytearray(o.bytes(j))
        require(len(placed) == 25 == t.fde[pc]-pc and placed[14:18] == bytes(4), 'visitor extent')
        struct.pack_into('<i', placed, 14, key-pc-18)
        require(placed == t.read(pc, 25), 'visitor placement')
    return sha(buf)


def replay(root, t, im):
    path, obj, fn, units = find(root/'reader')
    functions = {START: (path, obj, fn)}
    names, links, records, refs = {}, [], [], {}
    for pc, destinations in DESTS.items():
        path, unit, f = functions[pc]
        name, raw, fields, sec, pos = f
        length = len(raw)
        require(pc+length == t.fde[pc] == im.fdes[pc]['end'], 'FDE')
        frame = unwind.Object(path.read_bytes()).frame(sec, pos)
        require(unwind.cause(frame, im.frame(pc)) == 'equal', 'unwind')
        target = t.read(pc, length)
        masks = census.rows_for(f)
        score = census.byte_progress.compare(raw, target, masks)
        require(score['relocation_qualified'], 'instruction comparison')
        placed = bytearray(raw)
        for (x, kind, sym, add), dest in zip(fields, destinations, strict=True):
            symbol = sym.name or unit.sections[sym['st_shndx']].name
            require(add == -4 and raw[x:x+4] == bytes(4), 'RELA placeholder')
            if dest in GOT:
                expected, key = GOT[dest]
                require(kind == 9 and key in symbol and t.rel[dest] == expected, 'GOT')
            elif dest in CALLS or dest == DISPLAY:
                if dest == DISPLAY:
                    require(kind == 2 and 'Display' in symbol and raw[x-3:x] == bytes.fromhex('488d05'), 'display')
                else:
                    require(kind == 4 and CALLS[dest] in symbol and raw[x-1] == 0xe8, 'direct call')
                if dest != RESUME:
                    (p, u, callee), = [(p, u, c) for p, u in units.items() for c in u.funcs
                                      if c[0] == symbol.removeprefix('.text.')]
                    if dest in DESTS:
                        require(path == p and unit.referent(sym, 0)[:2] == callee[3:5], 'same object')
                        functions[dest] = p, u, callee
                    elif dest == DISPLAY:
                        require(callee[1] == t.read(dest, t.fde[dest]-dest), 'display body')
                    instruction_pc = pc+x-(3 if dest == DISPLAY else 1)
                    links.append((instruction_pc, dest, len(callee[1]), t.fde[dest]-dest))
            else:
                require(kind == 2, 'data PC32')
                result = data(unit, sym, dest, units, t)
                require(refs.setdefault(dest, result) == result, 'shared data')
            require(names.setdefault(dest, symbol) == symbol, 'shared symbol')
            delta = dest-pc-x-4
            struct.pack_into('<i', placed, x, delta)
            require(struct.pack('<i', delta+1) != target[x:x+4], 'destination shift')
        require(placed == target and placed != t.read(pc+1, length) and placed != target[:-1]
                and placed != target+b'\0', 'placement')
        for x in range(length):
            placed[x] ^= 1
            require(placed != target, 'corruption')
            placed[x] ^= 1
        records.append(dict(start=pc, end=pc+length, compiled=name, body_sha256=sha(raw),
                            target_body_sha256=sha(target), raw_equal_bytes=score['raw_equal_bytes'],
                            relocations=masks, destinations=destinations, fde=im.fdes[pc]['fde'],
                            cie=frame['cie'].hex(), cfa=frame['cfa'].hex(), personality=frame['personality'],
                            lsda=(frame['lsda'] or b'').hex(), sites=frame['sites']))
    row, *helpers = records
    body = fn[1]
    skip = {x+i for x, *_ in fn[2] for i in range(4)}
    peers = sorted((sum(x != y and i not in skip for i, (x, y) in enumerate(zip(body, t.read(a, len(body))))), a)
                   for a in t.bylen[len(body)])
    require(peers[0] == (0, START) and peers[1][0] > 0, 'peer ambiguity')
    plain = find(root/'plain')[2]
    owned = find(root/'owned')[2]
    require(len(plain[1]) == len(body) and len(owned[1]) == 767, 'control extents')
    diff = census.byte_progress.compare(plain[1], t.read(START, len(body)), census.rows_for(plain))
    require(len(diff['non_relocation_difference_offsets']) == 16, 'plain control')
    row.update(offset=0, component='exchange', dependency=None,
               symbol='Locus MessagePack byte visitor with Clearinghouses cleanup')
    doc = dict(target_sha256=SHA, windows=[row], crate='probe', windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], helpers=helpers, links=links,
               symbols=names, data=refs, peers=len(peers), closest=peers[:3],
               plain=[sha(plain[1]), diff['non_relocation_difference_offsets']],
               owned=[sha(owned[1]), len(owned[1])])
    return doc, body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.dirs[0].resolve() != args.dirs[1].resolve(), 'distinct builds')
    image, t = unwind.load_target(), census.Target()
    require(sha(image.data) == sha(t.raw) == SHA, 'digest')
    pc = 0x1ac9dda
    require(t.fde[0x1ac8460] == 0x1ace15a and t.read(pc, 5) == b'\xe8'+struct.pack('<i', START-pc-5), 'caller')
    doc, raw = replay(args.dirs[0], t, image)
    require((doc, raw) == replay(args.dirs[1], t, image), 'two builds')
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    for w in doc['windows']+doc['helpers']:
        print(hex(w['start']), hex(w['end']), w['raw_equal_bytes'], 'raw', len(w['relocations']),
              'sites, placed and unwind equal, LSDA bytes', len(w['lsda'])//2)
    for a, b, n, m in doc['links']:
        print(hex(a), '->', hex(b), n, 'vs', m)
    print('peers', doc['peers'], 'nearest', [(n, hex(a)) for n, a in doc['closest']])
    print('controls', doc['plain'], doc['owned'])
    for file, data in [('census.json', (json.dumps(doc, indent=1)+'\n').encode()), ('bodies.bin', raw)]:
        if args.write:
            (HERE/file).write_bytes(data)
        require((HERE/file).read_bytes() == data, file)
    census.HERE = HERE
    census.verify()
    if args.register:
        census.register()


if __name__ == '__main__':
    main()
