#!/usr/bin/env python3
"""Compare rebuilt functions with #115 FDE extents and account for every operand.

  match.py OBJROOT [--write]

plan.tsv lists: start VA, build directory under OBJROOT, crate marker and exact
symbol prefix. Code bytes are compared outside the object's own relocation fields.
Then the referent of every field is checked: functions by comparing their rebuilt
body, imports by name, Locations by source suffix, line and column, jump tables by
case offset, other constants by content. Nothing is executed.
"""
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'tools'))
import capstone
from elftools.elf.elffile import ELFFile
from byte_progress import compare
import unwind_compare_115 as uw

assert __debug__
sha = lambda b: hashlib.sha256(b).hexdigest()
IMAGE = uw.load_target()
DATA = IMAGE.data
with open(ROOT / uw.TARGET, 'rb') as fp:
    elf = ELFFile(fp)
    SEGS = [(s['p_vaddr'], s['p_filesz'], s['p_offset']) for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
    dyn = elf.get_section_by_name('.dynsym')
    RELATIVE, IMPORT = {}, {}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_info_type'] == 8:
            RELATIVE[r['r_offset']] = r['r_addend']
        elif r['r_info_type'] in (1, 6):
            IMPORT[r['r_offset']] = dyn.get_symbol(r['r_info_sym']).name
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
SHT_NOBITS = 8


def read(va, n):
    for v, z, o in SEGS:
        if v <= va and va + n <= v + z:
            return DATA[o + va - v:o + va - v + n]
    return None


def target_body(va):
    return IMAGE.body(va, IMAGE.fdes[va]['end'] - va) if va in IMAGE.fdes else None


class Build:
    """All post-LTO objects of one build, with functions indexed by symbol."""

    def __init__(self, path):
        self.objects = {f.name: uw.Object(f.read_bytes()) for f in sorted(path.glob('*.rcgu.o'))}
        assert self.objects, path
        self.functions, self.data = {}, {}
        for name, o in self.objects.items():
            for names, sec, pos, size in o.functions():
                for s in names:
                    self.functions.setdefault(s, []).append((name, sec, pos, size))
            for i, (n, kind, shndx, value, size) in enumerate(o.syms):
                if kind == 1 and 0 < shndx < len(o.sh):
                    self.data.setdefault(o.text(n), []).append((name, shndx, value, size))
        self.memo = {}

    def fields(self, key, target=None):
        name, sec, pos, size = key
        o, out = self.objects[name], []
        for at, (kind, sym, add) in sorted(o.relocations(sec).items()):
            if pos <= at < pos + size:
                out.append(dict(offset=at - pos, width=8 if kind in uw.WIDE else 4, kind=kind, addend=add))
                if kind in uw.RELAXATIONS_BY_KIND and target:
                    # Named psABI rewrite, accepted only where the target holds exactly those bytes.
                    code = self.code(key)
                    for rule in uw.RELAXATIONS_BY_KIND[kind]:
                        if uw.relaxation_bytes(code, target, at - pos, kind, rule):
                            out[-1]['relaxation'] = rule
                            break
        return out

    def code(self, key):
        name, sec, pos, size = key
        return self.objects[name].body(sec, pos, size)[0]

    def qualifies(self, symbol, va):
        """True/False for a body present in this build, None if it has none."""
        if (symbol, va) not in self.memo:
            rows, native, ok = self.functions.get(symbol, []), target_body(va), None
            for key in rows:
                ok = False
                o = self.objects[key[0]]
                code, places = o.body(*key[1:])
                if native and uw.same_code(code, places, native) and o.relaxed(key[1], key[2], code, native):
                    ok = True
                    break
            self.memo[symbol, va] = ok
        return self.memo[symbol, va]


def location(o, sec, off, va):
    """(suffix, line, column) equality of a core::panic::Location, or None if it is not one."""
    rel = o.relocations(sec).get(off)
    raw = o.section(sec)[off:off + 24]
    if rel is None or rel[0] != 1 or len(raw) != 24 or va not in RELATIVE:
        return None
    n, line, col = struct.unpack('<QII', raw[8:])
    m, x, y = struct.unpack('<QII', read(va + 8, 16) or bytes(16))
    if not (0 < n < 512 and 0 < m < 512 and line and col):
        return None
    _, _, s, v, _ = o.syms[rel[1]]
    try:
        a = o.section(s)[v + rel[2]:v + rel[2] + n].decode()
        b = read(RELATIVE[va], m).decode()
    except (UnicodeDecodeError, AttributeError):
        return None
    if '.rs' not in a or '.rs' not in b:
        return None
    clean = lambda p: re.split(r'/(?=(?:src|library)/)', p)[-1]
    return dict(kind='location', equal=(clean(a), line, col) == (clean(b), x, y),
                source=f'{a.split("/registry/src/")[-1]}:{line}:{col}', target=f'{b}:{x}:{y}')


def constant(o, sec, off, size, va):
    """Compare a constant outside its relocations; every bound extent comes from the object."""
    if o.sh[sec][1] == SHT_NOBITS:
        return dict(kind='bss', equal=None)
    got = location(o, sec, off, va)
    if got:
        return got
    whole = o.section(sec)
    flags, entry = o.sh[sec][2], o.sh[sec][9]
    if flags & 0x10 and not flags & 0x20 and entry:
        size = entry - off % entry
    end = off + size if size else len(whole)
    a, b = whole[off:end], read(va, end - off)
    if b is None or not a:
        return dict(kind='data', equal=False, bytes=len(a))
    mask = {k - off + j for k, r in o.relocations(sec).items() if off <= k < end for j in range(8 if r[0] in uw.WIDE else 4)}
    bad = [k for k in range(len(a)) if k not in mask and a[k] != b[k]]
    first = next((k for k in bad), len(a))
    return dict(kind='data', equal=not bad, bytes=len(a), masked=len(mask), common_prefix=first)


def jump_table(o, sec, off, text, pos, va, start, size):
    """Leading case offsets that name instructions of this function."""
    rows, k = o.relocations(sec), 0
    while off + 4 * k in rows:
        kind, sym, add = rows[off + 4 * k]
        _, _, s, v, _ = o.syms[sym]
        case = v + add - 4 * k - pos
        if kind != 2 or s != text or not 0 <= case < size:
            break
        raw = read(va + 4 * k, 4)
        if raw is None or va + struct.unpack('<i', raw)[0] - start != case:
            return dict(kind='jump-table', equal=False, cases=k)
        k += 1
    return dict(kind='jump-table', equal=k > 0, cases=k) if k else None


def bind(build, key, start):
    name, sec, pos, size = key
    o, native = build.objects[name], target_body(start)
    ends = {}
    for ins in CS.disasm(native, start):
        for k in range(ins.address, ins.address + ins.size):
            ends[k] = ins.address + ins.size
    out, seen = [], {}
    for at, (kind, sym, add) in sorted(o.relocations(sec).items()):
        if not pos <= at < pos + size:
            continue
        place = start + at - pos
        label, row = o.symbol(sym), dict(offset=at - pos)
        _, _, shndx, value, dsize = o.syms[sym]
        if kind in (19, 22, 23):
            out.append(dict(row, kind='tls', symbol=label, equal=None))
            continue
        if kind == 1:
            out.append(dict(row, kind='absolute', symbol=label, equal=None))
            continue
        disp = struct.unpack('<i', native[at - pos:at - pos + 4])[0]
        dest = place + disp - add
        eff = ends[place] - place + add
        row.update(symbol=label, destination=hex(dest + eff))
        if kind in (9, 41, 42):
            assert add == -4
            if dest in IMPORT:
                row.update(kind='import', target=IMPORT[dest], equal=IMPORT[dest] == label or None)
                if IMPORT[dest] != label:
                    row['equal'] = False
                out.append(row)
                continue
            dest = RELATIVE.get(dest)
            assert dest is not None, (hex(start), hex(place))
            row['destination'], eff = hex(dest), 0
        if seen.setdefault((label, value), dest) != dest and not label.startswith('.'):
            # One rebuilt symbol, two node destinations. The later site is an unequal operand.
            out.append(dict(row, kind='conflict', equal=False))
            continue
        if dest + eff in IMAGE.fdes and (label in build.functions or shndx == 0 or o.sh[shndx][2] & 4):
            names = [label] if label in build.functions else [
                s for s, rs in build.functions.items() if (name, shndx, value) in {r[:3] for r in rs}]
            verdict = build.qualifies(names[0], dest + eff) if names else None
            row.update(kind='function', symbol=names[0] if names else label, equal=verdict)
        elif 0 < shndx < len(o.sh):
            row.update(jump_table(o, shndx, value + eff, sec, pos, dest + eff, start, size)
                       or constant(o, shndx, value + eff, dsize - eff if o.syms[sym][1] == 1 and dsize > eff else 0, dest + eff))
        else:
            other = build.data.get(label, [])
            if other:
                f, s, v, n = other[0]
                row.update(constant(build.objects[f], s, v + eff, n - eff, dest + eff))
            else:
                row.update(kind='external', equal=None)
        out.append(row)
    return out


def measure(build, key, symbol, start):
    native, code = target_body(start), build.code(key)
    fields = build.fields(key, native)
    assert key[3] == len(native), (hex(start), key[3], len(native))
    result = compare(code, native, fields)
    assert result['relocation_qualified'], hex(start)
    # Controls: one changed fixed byte, a shifted extent and a missing field are all rejected.
    fixed = next(k for k in range(len(code)) if all(not f['offset'] - 3 <= k < f['offset'] + 8 for f in fields))
    assert not compare(code[:fixed] + bytes([code[fixed] ^ 1]) + code[fixed + 1:], native, fields)['relocation_qualified']
    shifted = IMAGE.body(start + 1, len(code))
    try:
        assert not compare(code, shifted, fields)['relocation_qualified']
    except ValueError:
        pass
    plain = [f for f in fields if f['kind'] in (2, 4, 9)]
    if plain and native[plain[0]['offset']:plain[0]['offset'] + 4] != bytes(4):
        assert not compare(code, native, [f for f in fields if f is not plain[0]])['relocation_qualified']
    frame, want = build.objects[key[0]].frame(key[1], key[2]), IMAGE.frame(start)
    unwind = uw.cause(frame, want) if frame else 'no-record'
    return dict(start=start, end=start + len(code), symbol=symbol, target_body_sha256=sha(native),
                source_body_sha256=sha(code), relocations=fields, unwind=unwind,
                raw_equal_bytes=result['raw_equal_bytes'], fixed_bytes=result['non_relocation_bytes'],
                operands=bind(build, key, start))


def main():
    root, write = Path(sys.argv[1]), sys.argv[2:] == ['--write']
    assert write or not sys.argv[2:]
    plan = list(csv.DictReader((HERE / 'plan.tsv').open(), delimiter='\t'))
    builds, records, bodies, place = {}, [], b'', {}
    for p in plan:
        if p['build'] not in builds:
            builds[p['build']] = Build(root / p['build'])
        b, start = builds[p['build']], int(p['start'], 16)
        native = target_body(start)
        found = []
        for s, rows in b.functions.items():
            if re.sub(r'17h[0-9a-f]{16}E.*$', '', s) == p['symbol']:
                for key in rows:
                    if key[3] == len(native):
                        try:
                            if compare(b.code(key), native, b.fields(key, native))['relocation_qualified']:
                                found.append((key, s))
                        except ValueError:
                            pass
        assert found, (p['start'], p['build'], p['symbol'])
        assert len({b.code(k) for k, _ in found}) == 1
        # Equal bodies of one generic: keep the one whose operands bind best.
        rows = [measure(b, k, s, start) for k, s in found]
        r = max(rows, key=lambda r: (sum(o['equal'] is True for o in r['operands']),
                                     -sum(o['equal'] is False for o in r['operands']), r['symbol']))
        code = next(b.code(k) for k, s in found)
        if sha(code) not in place:
            place[sha(code)] = len(bodies)
            bodies += code
        r.update(build=p['build'], source_offset=place[sha(code)], label=p['label'])
        records.append(r)
        t = [sum(o['equal'] is v for o in r['operands']) for v in (True, False, None)]
        print(p['start'], len(code), 'raw', r['raw_equal_bytes'], 'fixed', r['fixed_bytes'], 'fields', len(r['relocations']),
              'operands equal/unequal/unbound', *t, 'unwind', r['unwind'])
    print(len(records), 'extents', sum(r['end'] - r['start'] for r in records), 'bytes')
    doc = json.dumps(dict(target_sha256=uw.SHA256, records=records), indent=0, sort_keys=True).encode() + b'\n'
    for name, data in (('bodies.bin', bodies), ('census.json', doc)):
        if write:
            (HERE / name).write_bytes(data)
        assert re.sub(rb'17h[0-9a-f]{16}E', b'', (HERE / name).read_bytes()) == re.sub(rb'17h[0-9a-f]{16}E', b'', data), name


if __name__ == '__main__':
    main()
