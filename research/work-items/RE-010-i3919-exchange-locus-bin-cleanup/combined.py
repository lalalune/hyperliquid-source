"""Resolve reader error paths by symbol in a joint six-unit build."""
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

BASE = Path('research/work-items')
SHORT = BASE/'RE-010-i3919-exchange-bin-visitors'
LONG = BASE/'RE-010-i3919-exchange-locus-bin-cleanup'
sys.path.insert(0, str(SHORT))
from check import SHA, census, require, sha, unwind

READERS = [0x4814850, 0x48142e0, 0x183c570]
LOW = (0x17fbb40, 0x18be120, 0x2d49fb0)
HIGH = (0x47d2d20, 0x4892290, 0x57a6f70)
CHILD = {0x276aa70: (0x183c570, 91), 0x274c940: (0x183c570, 229), 0x50bed80: (0x48142e0, 308)}
SLOTS = {0x64df6c8: 0x1689420, 0x64df6e8: 0x141e3a0, 0x64df480: 0x6355830, 0x64df498: 0x141e264}


EXPECT = {
    0x276aa70: (0x64395f8, 0x2773990, 0x7c8112, b'struct Context'),
    0x274c940: (0x643a558, 0x2773c70, 0x7d175b, b'tuple struct Clearinghouses'),
    0x50bed80: (0x64a0b00, 0x50d8d10, 0x450200, b'tuple struct Ntl'),
}


def check_visitor(t, item, pc, dest):
    _, unit, f = item
    ptr, method, key, text = EXPECT[pc]
    _, kind, table, add = f[2][0]
    require((dest, kind, add) == (ptr, 2, -4), 'visitor operand')
    i, off, _ = unit.referent(table, 0)
    require(off == 0 and unit.bytes(i) == t.read(ptr, 32) and t.rel[ptr+24] == method, 'Expected table')
    (x, (k, sym, a)), = unit.relocs[i].items()
    require((x, k, a) == (24, 1, 0), 'method pointer')
    j, pos, _ = unit.referent(sym, 0)
    (x, (k, literal, a)), = unit.relocs[j].items()
    require((pos, x, k, a) == (0, 14, 2, -4), 'formatter')
    i, at, size = unit.referent(literal, 0)
    data = unit.bytes(i)
    require(data[at:at+(size or len(data))] == text == t.read(key, len(text)), 'visitor text')
    body = bytearray(unit.bytes(j))
    require(body[14:18] == bytes(4) and len(body) == t.fde[method]-method == 25, 'extent')
    struct.pack_into('<i', body, 14, key-method-18)
    require(body == t.read(method, 25), 'formatter placement')
    return text.decode()


def inspect(root, count, im, t):
    units = {p: census.Obj(p) for p in sorted((root/f'group{count}').glob('lib.probe.*.rcgu.o'))}
    require(len(units) == {6: 6, 16: 13, 1: 1}[count], 'units')
    functions = [(p, u, f) for p, u in units.items() for f in u.funcs]
    report = []

    def one(pattern):
        found, = [item for item in functions if pattern in item[2][0]]
        return found

    def resolve(item, x):
        path, o, f = item
        (kind, s, add), = [(k, s, a) for off, k, s, a in f[2] if off == x]
        name = (s.name or o.sections[s['st_shndx']].name).removeprefix('.text.')
        require(kind in (2, 4) and add == -4, 'operand')
        target, = [v for v in functions if v[2][0] == name]
        if target[0] == path:
            require(o.referent(s, 0)[:2] == target[2][3:5], 'local section')
        else:
            require(s['st_shndx'] == 'SHN_UNDEF', 'external linkage')
        return target

    parents = {a: one(f'2p{n}8read_seq17') for n, a in enumerate(READERS)}
    length = one('14invalid_length17')
    custom = one('failure..Error$u20$as$u20$serde_core..de..Error$GT$6custom')
    sizes = [len(item[2][1]) for item in [*parents.values(), length, custom]]
    report.append(f'{count} units requested, {len(units)} emitted {sizes}')
    if count == 1:
        require(sizes == [306, 718, 781, 93, 225], 'inlining control')
        return report
    require(sizes == [225, 566, 743, 93, 154], 'extents')
    alt = one('rmp_serde..decode..Error$u20$as$u20$serde_core..de..Error$GT$6custom')
    require(len(alt[2][1]) == 157, 'alternative extent')
    report.append('alternative 157 '+sha(alt[2][1]))
    frames = {}

    def match(item, pc, sites):
        path, o, fn = item
        name, code, fields, sec, pos = fn
        target = t.read(pc, len(code))
        require(pc+len(code) == t.fde[pc] and im.fdes[pc]['end'] == t.fde[pc], 'bounds')
        if path not in frames:
            frames[path] = unwind.Object(path.read_bytes())
        frame = frames[path].frame(sec, pos)
        expected = im.frame(pc)
        result = unwind.cause(frame, expected)
        if count == 16 and pc in (*LOW[1:], *HIGH[1:]):
            require(result == 'padding' and abs(len(frame['cfa']) - len(expected['cfa'])) == 4, 'padding control')
        else:
            require(result == 'equal', f'unwind {pc:#x} {result}')
        score = census.byte_progress.compare(code, target, census.rows_for(fn))
        require(score['relocation_qualified'], 'unmasked difference')
        placed = bytearray(code)
        for (x, k, s, add), (off, typ, dest) in zip(fields, sites, strict=True):
            require((x, k, add) == (off, typ, -4) and code[x:x+4] == bytes(4), 'relocation')
            delta = dest-pc-x-4
            struct.pack_into('<i', placed, x, delta)
            require(struct.pack('<i', delta+1) != target[x:x+4], 'destination control')
        require(placed == target and placed != t.read(pc+1, len(code)), 'placement')
        for i in range(len(placed)):
            placed[i] ^= 1
            require(placed != target, 'corruption')
            placed[i] ^= 1
        report.append(f"{pc:#x} {len(code)} raw {score['raw_equal_bytes']} slots {len(sites)} "
                      f"unwind {result} {sha(code)} {name}")

    saved = {}
    for packet in (SHORT, LONG):
        doc = json.loads((packet/'census.json').read_text())
        require(doc['target_sha256'] == SHA, 'input')
        for row in doc['windows']+doc.get('helpers', []):
            saved[row['start']] = row
    entries = dict(parents)
    for a, (parent, x) in CHILD.items():
        entries[a] = resolve(parents[parent], x)
    require(entries[0x274c940][2][1] == entries[0x50bed80][2][1], 'ambiguous bodies')
    total = 0
    for a, item in entries.items():
        invalid, error, display = LOW if a in (0x183c570, 0x276aa70, 0x274c940) else HIGH
        if a == 0x50bed80:
            sites = [(35, 2, 0x64a0b00), (57, 9, 0x64dfed0), (79, 2, display),
                     (91, 2, 0x44f07a), (101, 4, error)]
        else:
            row = saved[a]
            require(sha(item[2][1]) == row['body_sha256'], 'prior object')
            if 'sites' in row and 'destinations' not in row:
                sites = [(x, k, dest) for x, k, _, dest in row['sites']]
            else:
                sites = [(r['offset'], r['type'], dest)
                         for r, dest in zip(row['relocations'], row['destinations'], strict=True)]
        match(item, a, sites)
        if a in CHILD:
            text = check_visitor(t, item, a, sites[0][2])
            report.append(f'{sites[0][2]:#x} {text}')
        for x, k, dest in sites:
            if dest in (invalid, error):
                require(k == 4 and item[2][1][x-1] == 0xe8, 'call')
                resolved = resolve(item, x)
                require(resolved == (length if dest == invalid else custom) and resolved != alt, 'helper')
                report.append(f'{a+x-1:#x} -> {dest:#x}')
                total += 1
            if dest == display:
                require(resolve(item, x) == resolve(length, 58), 'shared display')
    require(total == 11, 'edge count')
    require(resolve(length, 80) == custom, 'length error handoff')
    for invalid, error, display in (LOW, HIGH):
        match(length, invalid, [(36, 9, 0x64df6c8), (58, 2, display), (70, 2, 0x44a7ff), (80, 4, error)])
        match(custom, error, [(31, 9, 0x64df6e8), (50, 9, 0x64df480), (73, 9, 0x64df508), (150, 9, 0x64df498)])
        match(resolve(length, 58), display, [])
    o = length[1]
    s, = [s for x, _, s, _ in length[2][2] if x == 70]
    i, pos, n = o.referent(s, 0)
    require(n == 31 and o.bytes(i)[pos:pos+n] == t.read(0x44a7ff, n), 'format string')
    require('Display' in length[2][2][0][2].name, 'integer formatter')
    for (_, _, sym, _), key in zip(custom[2][2], ['format_inner', '_rjem_malloc', 'memcpy', 'handle_error'], strict=True):
        require(key in sym.name, 'external symbol')
    return report


if __name__ == '__main__':
    a, b = map(Path, sys.argv[1:])
    require(a.resolve() != b.resolve(), 'independent trees')
    im, t = unwind.load_target(), census.Target()
    require(sha(im.data) == sha(t.raw) == SHA, 'digest')
    require(all(t.rel[slot] == dest for slot, dest in SLOTS.items()), 'GOT')
    with Path('artifacts/node/115/hl-node').open('rb') as stream:
        elf = ELFFile(stream)
        (info, add), = [(i, d) for x, i, d in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
                        if x == 0x64df508]
        require(info & 0xffffffff == 6 and add == 0 and
                elf.get_section_by_name('.dynsym').get_symbol(info >> 32).name == 'memcpy', 'memcpy')
    print('RE-010 #3919 Linux x86-64 node #115', SHA)
    for count in (6, 16, 1):
        left, right = [inspect(root, count, im, t) for root in (a, b)]
        require(left == right, 'build drift')
        print(*left, sep='\n')
