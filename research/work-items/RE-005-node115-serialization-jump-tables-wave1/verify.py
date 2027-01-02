#!/usr/bin/env python3
"""RE-005: compare the jump tables of six rebuilt serialization windows with node #115.

Each listed packet is rebuilt with its own rebuild.py build commands (rustc 1.95.0). In the
rebuilt object a jump table is a .rodata section reached by an R_X86_64_PC32 row of the
function; its entries are R_X86_64_PC32 rows into the function's own .text section, one per
case, and give the block offset S + A - P (the label difference .LBB - .LJTI). In #115 the same
lea field gives the table base and each int32 entry gives base + entry. Both must name the same
offsets inside the window, entry by entry, and the rebuilt body must equal #115 outside its
relocation fields. Static only: the binary is read as data and never executed.

  verify.py           rebuild, re-derive and compare with records.json
  verify.py --write   rewrite records.json
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402

BINARY = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RECORDS = PACKET / 'records.json'
SOURCES = ['RE-005-node115-serialization-enum-size-encoders',
           'RE-005-node115-serialization-forward-frame-encoders']
PC32 = 2


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fde_extents(data, eh):
    """pc_begin -> [pc_range] for every FDE in .eh_frame (CIE augmentation z, R, L, P)."""
    base, blob = eh['address'], data[eh['offset']:eh['offset'] + eh['size']]

    def uleb(p):
        value = shift = 0
        while True:
            b = blob[p]
            p += 1
            value |= (b & 0x7f) << shift
            shift += 7
            if b < 0x80:
                return value, p

    def encoded(p, enc):
        size = {0x02: 2, 0x03: 4, 0x04: 8, 0x0a: 2, 0x0b: 4, 0x0c: 8}[enc & 0x0f]
        value = int.from_bytes(blob[p:p + size], 'little', signed=bool(enc & 0x08))
        if enc & 0x70 == 0x10:
            value += base + p
        elif enc & 0x70:
            raise ValueError('unsupported pointer encoding %#x' % enc)
        return value, p + size

    cies, fdes, pos = {}, {}, 0
    while pos + 4 <= len(blob):
        length = struct.unpack_from('<I', blob, pos)[0]
        if length == 0:
            break
        body = pos + 4
        cie_id = struct.unpack_from('<I', blob, body)[0]
        if cie_id == 0:
            p = body + 5
            end = blob.index(b'\0', p)
            aug = blob[p:end].decode()
            _, p = uleb(end + 1)
            while blob[p] & 0x80:
                p += 1
            p += 2
            enc = 0
            if aug.startswith('z'):
                _, p = uleb(p)
                for ch in aug[1:]:
                    if ch == 'R':
                        enc, p = blob[p], p + 1
                    elif ch == 'L':
                        p += 1
                    elif ch == 'P':
                        _, p = encoded(p + 1, blob[p] & 0x7f)
            cies[pos] = enc
        else:
            enc = cies[body - cie_id]
            start, p = encoded(body + 4, enc)
            span, _ = encoded(p, enc & 0x0f)
            fdes.setdefault(start, []).append(span)
        pos = body + length
    return fdes


class Obj:
    """Sections, symbols and relocations of a relocatable ELF, keeping each symbol's section."""
    def __init__(self, data):
        self.data = data
        shoff = struct.unpack_from('<Q', data, 40)[0]
        count, shstrndx = struct.unpack_from('<HH', data, 60)
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i) for i in range(count)]
        names = self.sh[shstrndx][4]
        self.names = [data[names + s[0]:data.index(b'\0', names + s[0])].decode() for s in self.sh]
        symtab = next(s for s in self.sh if s[1] == 2)
        strs = self.sh[symtab[6]][4]
        self.syms = []
        for pos in range(symtab[4], symtab[4] + symtab[5], 24):
            name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', data, pos)
            self.syms.append((data[strs + name:data.index(b'\0', strs + name)].decode(), info & 15, shndx, value, size))
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                rows = []
                for pos in range(s[4], s[4] + s[5], 24):
                    off, info, add = struct.unpack_from('<QQq', data, pos)
                    sym = self.syms[info >> 32]
                    rows.append({'offset': off, 'kind': info & 0xffffffff, 'addend': add, 'shndx': sym[2],
                                 'value': sym[3]})
                self.rel[s[7]] = rows

    def body(self, sec):
        s = self.sh[sec]
        return self.data[s[4]:s[4] + s[5]]


def rebuilt_tables(obj, fsec):
    """[(code offset of the lea disp32 field, [block offsets])] for the function in section fsec."""
    out = []
    for r in obj.rel.get(fsec, []):
        if r['kind'] != PC32 or not obj.names[r['shndx']].startswith('.rodata'):
            continue
        table = r['value'] + r['addend'] + 4          # RIP-relative: the field is the lea's last 4 bytes
        rows = sorted((x for x in obj.rel.get(r['shndx'], []) if x['shndx'] == fsec and x['offset'] >= table),
                      key=lambda x: x['offset'])
        blocks = []
        for i, x in enumerate(rows):
            if x['offset'] != table + 4 * i or x['kind'] != PC32:
                raise ValueError("rebuilt_tables jump table gap")
            blocks.append(x['value'] + x['addend'] - 4 * i)
        if blocks:
            out.append((r['offset'], blocks))
    return out


class Node:
    def __init__(self, data):
        self.data = data
        self.secs = [s for s in sections(data) if s['address'] and s['size']]
        self.fde = fde_extents(data, next(s for s in self.secs if s['name'] == '.eh_frame'))

    def read(self, va, n):
        for s in self.secs:
            if s['type'] != 8 and s['address'] <= va and va + n <= s['address'] + s['size']:
                off = s['offset'] + va - s['address']
                return self.data[off:off + n]
        raise ValueError('unmapped %#x' % va)

    def section(self, va):
        return next((s['name'] for s in self.secs if s['address'] <= va < s['address'] + s['size']), None)

    def table(self, start, lea_field, count):
        base = start + lea_field + 4 + struct.unpack('<i', self.read(start + lea_field, 4))[0]
        return base, [base + e - start for e in struct.unpack('<%di' % count, self.read(base, 4 * count))]


@contextlib.contextmanager
def kept(dest):
    """Stand-in for tempfile.TemporaryDirectory that leaves the build outputs in dest."""
    dest.mkdir(parents=True, exist_ok=True)
    yield str(dest)


def build_objects(module, lib, program, units, dest):
    """Run the source packet's own build() and return the rcgu objects it left behind."""
    original = module.tempfile.TemporaryDirectory
    module.tempfile.TemporaryDirectory = lambda *a, **k: kept(dest)
    try:
        module.build(lib, program, units)
    finally:
        module.tempfile.TemporaryDirectory = original
    return [Obj(p.read_bytes()) for p in sorted(dest.glob(f'{program}.*.rcgu.o')) if p.read_bytes()[:4] == b'\x7fELF']


def compare(node, start, size, rebuilt_body, rows, tables):
    """Problems for one window: binding of the body, then every table entry."""
    problems = []
    code = node.read(start, size)
    fields = set()
    for r in rows:
        fields.update(range(r['offset'], r['offset'] + 4))
    if node.fde.get(start) != [size] or len(rebuilt_body) != size:
        problems.append('%#x rebuilt size %d, FDE %s' % (start, len(rebuilt_body), node.fde.get(start)))
    elif any(a != b for i, (a, b) in enumerate(zip(rebuilt_body, code)) if i not in fields):
        problems.append('%#x rebuilt body differs outside relocation fields' % start)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    starts = {i.address - start for i in md.disasm(code, start)}
    out = []
    for lea_field, blocks in tables:
        base, offsets = node.table(start, lea_field, len(blocks))
        if node.section(base) != '.rodata':
            problems.append('%#x table %#x outside .rodata' % (start, base))
        if offsets != blocks:
            problems.append('%#x table %#x differs at %s' % (start, base, [i for i, (a, b) in enumerate(zip(blocks, offsets)) if a != b]))
        if not set(offsets) <= starts:
            problems.append('%#x table %#x entry outside an instruction start' % (start, base))
        out.append({'lea_field': lea_field, 'table': hex(base), 'entries': len(blocks), 'block_offsets': blocks,
                    'node_bytes_sha256': sha(node.read(base, 4 * len(blocks)))})
    return out, problems


def run(node, workdir):
    windows, problems = [], []
    for name in SOURCES:
        spec = importlib.util.spec_from_file_location('src_' + name.replace('-', '_'),
                                                      ROOT / 'research/work-items' / name / 'rebuild.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for lib, program, key, target, units in module.WINDOWS:
            objs = build_objects(module, lib, program, units, workdir / name / f'{lib}-{program}-{units}')
            hits = [(o, sec, sym, size) for o in objs for sym, kind, sec, _, size in o.syms
                    if kind == 2 and sec and size and module._classify(program, sym, size) == key]
            if len(hits) != 1:
                problems.append('%s %s: %d compiled functions' % (name, key, len(hits)))
                continue
            obj, sec, sym, size = hits[0]
            tables = rebuilt_tables(obj, sec)
            res, bad = compare(node, target, size, obj.body(sec), obj.rel.get(sec, []), tables)
            problems += bad
            windows.append({'packet': name, 'key': key, 'start': hex(target), 'size': size, 'symbol': sym,
                            'rebuilt_body_sha256': sha(obj.body(sec)), 'tables': res})
    return windows, problems


def controls(node, windows):
    """Corrupted inputs that the comparison must reject."""
    w = next(x for x in windows if x['tables'] and x['tables'][0]['entries'] >= 3 and
             len(set(x['tables'][0]['block_offsets'])) >= 2)
    t = w['tables'][0]
    start = int(w['start'], 16)
    blocks = t['block_offsets']
    i = next(k for k in range(1, len(blocks)) if blocks[k] != blocks[0])
    swapped = list(blocks)
    swapped[0], swapped[i] = swapped[i], swapped[0]
    cases = [
        (start, [(t['lea_field'], swapped)]),                     # two cases exchanged
        (start, [(t['lea_field'] + 1, blocks)]),                  # table base read one byte off
        (start, [(t['lea_field'], [b + 1 for b in blocks])]),     # every block one byte later
    ]
    other = next(x for x in windows if x['start'] != w['start'] and x['tables'])
    cases.append((int(other['start'], 16), [(t['lea_field'], blocks)]))   # another window's table
    rejected = 0
    for va, tables in cases:
        size = next(x['size'] for x in windows if int(x['start'], 16) == va)
        code = node.read(va, size)
        try:
            _, bad = compare(node, va, size, code, [], tables)
        except (ValueError, struct.error):
            bad = ['unreadable']
        rejected += bool(bad)
    return rejected, len(cases)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    data = BINARY.read_bytes()
    if sha(data) != SHA256:
        raise SystemExit('node #115 digest mismatch')
    node = Node(data)
    with tempfile.TemporaryDirectory() as tmp:
        windows, problems = run(node, Path(tmp))
    if problems:
        raise SystemExit('FAIL\n' + '\n'.join(problems))
    rejected, total = controls(node, windows)
    if rejected != total:
        raise SystemExit('FAIL: %d of %d corrupted controls rejected' % (rejected, total))
    tables = [t for w in windows for t in w['tables']]
    doc = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': SHA256}, 'sources': SOURCES,
           'summary': {'windows': len(windows), 'tables': len(tables), 'entries': sum(t['entries'] for t in tables),
                       'controls_rejected': rejected, 'controls': total},
           'windows': windows}
    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if args.write:
        RECORDS.write_text(text)
    elif RECORDS.read_text() != text:
        raise SystemExit('FAIL: rebuilt tables differ from records.json')
    for w in windows:
        for t in w['tables']:
            print('%s %-22s table %s: %2d entries equal (%s)' % (w['start'], w['key'], t['table'], t['entries'],
                                                                 ' '.join(map(str, t['block_offsets']))))
    s = doc['summary']
    print('windows %d, jump tables %d, entries %d equal; bodies equal outside relocation fields'
          % (s['windows'], s['tables'], s['entries']))
    print('PASS, %d of %d corrupted controls rejected' % (rejected, total))


if __name__ == '__main__':
    main()
