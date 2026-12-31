#!/usr/bin/env python3
"""Compare the rebuilt bole settle-leg closure with node #115 0x2c62590..0x2c6281a.

  python3 verify.py                 check the committed body against the node (no build)
  python3 verify.py --rebuild       also build harness/ offline in a fresh directory and require the same records
  python3 verify.py --self-test     also require that corrupted inputs are refused
  python3 verify.py --write         rebuild and write body.bin and records.json
"""
import argparse, bisect, hashlib, json, os, re, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import fde_extents  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA115 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2c62590, 0x2c6281a
SYMBOL = 'settle_two28_$u7b$$u7b$closure'
# Name of the compiled reference -> (how the node reaches it, destination or import name).
BINDINGS = {
    'hl_bole_l1::settle::quote': ('direct', 0x2762570),
    'base::l1_map::L1Map::insert': ('direct', 0x2dc3900),
    'IntoIter::dying_next': ('direct', 0x2444fa0),
    '_Unwind_Resume': ('plt', '_Unwind_Resume'),
    'memcpy': ('got', 'memcpy'),
    '_rjem_sdallocx': ('got', 0x635de30),
}
sha = lambda b: hashlib.sha256(b).hexdigest()


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class Elf:
    def __init__(self, data):
        self.d = data
        shoff = struct.unpack_from('<Q', data, 40)[0]
        num, stri = struct.unpack_from('<HH', data, 60)
        self.s = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i) for i in range(num)]
        self.names = [self.cstr(self.s[stri][4] + x[0]) for x in self.s]

    def cstr(self, pos):
        return self.d[pos:self.d.index(b'\0', pos)].decode()

    def body(self, i):
        return self.d[self.s[i][4]:self.s[i][4] + self.s[i][5]]

    def read(self, va, size):
        for x in self.s:
            if x[1] != 8 and x[2] & 2 and x[3] <= va and va + size <= x[3] + x[5]:
                return self.d[x[4] + va - x[3]:][:size]
        raise ValueError('address %#x is in no section' % va)

    def symbol(self, table, i):
        name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', self.body(table), 24 * i)
        text = self.cstr(self.s[self.s[table][6]][4] + name)
        if info & 15 == 3:
            text = self.names[shndx]
        return text, info & 15, shndx, value, size


H = r'17h[0-9a-f]{16}E(\.llvm\.\d+)?'
MANGLED = {
    'hl_bole_l1::settle::quote': r'(\.text\.)?_ZN10hl_bole_l16settle5quote' + H,
    'base::l1_map::L1Map::insert': r'_ZN4base6l1_map18L1Map\$LT\$K\$C\$V\$GT\$6insert' + H,
    'IntoIter::dying_next': r'_ZN5alloc11collections5btree3map25IntoIter\$LT\$K\$C\$V\$C\$A\$GT\$10dying_next' + H,
}


def short(name):
    for want in BINDINGS:
        if re.fullmatch(MANGLED.get(want, re.escape(want)), name):
            return want
    raise ValueError('unexpected reference ' + name)


def compiled(path):
    """Body, relocations and exception table of the closure in one compiled object."""
    elf = Elf(path.read_bytes())
    symtab = next(i for i, x in enumerate(elf.s) if x[1] == 2)
    found = []
    for i in range(elf.s[symtab][5] // 24):
        name, kind, shndx, value, size = elf.symbol(symtab, i)
        if kind == 2 and SYMBOL in name:
            found.append((shndx, value, size))
    if not found:
        return None
    if len(found) != 1 or found[0][1] != 0 or found[0][2] != elf.s[found[0][0]][5]:
        raise ValueError('the closure is not one complete section')
    text = found[0][0]
    rela = [i for i, x in enumerate(elf.s) if x[1] == 4 and x[7] == text]
    relocs = []
    for i in rela:
        for off, info, add in struct.iter_unpack('<QQq', elf.body(i)):
            relocs.append({'offset': off, 'kind': info & 0xffffffff, 'width': 4, 'addend': add,
                           'symbol': short(elf.symbol(symtab, info >> 32)[0])})
    table = elf.names.index('.gcc_except_table' + elf.names[text][len('.text'):])
    if any(x[1] == 4 and x[7] == table for x in elf.s):
        raise ValueError('the exception table has relocations')
    return elf.body(text), sorted(relocs, key=lambda r: r['offset']), elf.body(table)


def build():
    with tempfile.TemporaryDirectory(prefix='bole-settle-leg-') as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps')
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        subprocess.run(['cargo', '+1.95.0', 'build', '-q', '--release', '--target', 'x86_64-unknown-linux-gnu',
                        '--offline', '--locked'], cwd=HERE / 'harness', env=env, check=True, stderr=subprocess.DEVNULL)
        deps = Path(tmp) / 'x86_64-unknown-linux-gnu/release/deps'
        found = [c for c in map(compiled, sorted(deps.glob('*hl_bole_l1*.rcgu.o.rcgu.o'))) if c]
    if len(found) != 1:
        raise ValueError('closure found in %d objects' % len(found))
    return found[0]


class Node:
    def __init__(self):
        data = NODE.read_bytes()
        if sha(data) != SHA115:
            raise ValueError('not node #115')
        self.elf = elf = Elf(data)
        self.fdes = sorted((r['start'], r['end'], r['lsda']) for r in fde_extents.eh_frame_records(data)[1])
        dyn = elf.names.index('.dynsym')
        self.slots = {}
        for i, x in enumerate(elf.s):
            if x[1] == 4 and x[2] & 2:
                for off, info, add in struct.iter_unpack('<QQq', elf.body(i)):
                    kind = info & 0xffffffff
                    self.slots[off] = add if kind == 8 else elf.symbol(dyn, info >> 32)[0]

    def fde(self, va):
        i = bisect.bisect_left(self.fdes, (va,))
        if i == len(self.fdes) or self.fdes[i][0] != va:
            raise ValueError('no unwind record starts at %#x' % va)
        return self.fdes[i]


def compare(node, target, body, relocs, table):
    """Every byte outside relocation fields is equal and every relocation reaches its bound destination."""
    start, end, lsda = node.fde(START)
    if end != END or len(target) != END - START:
        raise ValueError('extent')
    if len(body) != len(target):
        raise ValueError('body size %d, node %d' % (len(body), len(target)))
    field = set()
    out = []
    for r in relocs:
        span = range(r['offset'], r['offset'] + 4)
        if field & set(span) or span[-1] >= len(body) or r['kind'] not in (2, 4, 9, 41, 42):
            raise ValueError('relocation field at %#x' % r['offset'])
        field |= set(span)
        place = START + r['offset']
        reached = place + struct.unpack_from('<i', target, r['offset'])[0] - r['addend']
        how, want = BINDINGS[r['symbol']]
        if how == 'direct':
            if r['kind'] not in (2, 4):
                raise ValueError('relocation kind')
            node.fde(reached)
            got = reached
        elif how == 'got':
            if r['kind'] not in (9, 41):
                raise ValueError('relocation kind')
            got = node.slots.get(reached)
        else:
            stub = node.elf.read(reached, 6)
            if stub[:2] != b'\xff\x25':
                raise ValueError('not a PLT entry')
            got = node.slots.get(reached + 6 + struct.unpack('<i', stub[2:])[0])
        if got != want:
            raise ValueError('%s reaches %r, expected %r' % (r['symbol'], got, want))
        out.append(dict(r, node_reaches=hex(reached), via=how))
    diff = [i for i in range(len(body)) if i not in field and body[i] != target[i]]
    if diff:
        raise ValueError('%d bytes differ outside relocations, first at %#x' % (len(diff), diff[0]))
    if node.elf.read(lsda, len(table)) != table:
        raise ValueError('exception table')
    return out, len(field), sum(a == b for a, b in zip(body, target)), lsda


def records(node, body, relocs, table):
    target = node.elf.read(START, END - START)
    rel, fields, raw, lsda = compare(node, target, body, relocs, table)
    return {
        'work_item': HERE.name, 'issue': '#3908', 'component': 'assets', 'toolchain': 'rustc 1.95.0',
        'target': {'artifact': 'node115', 'sha256': SHA115, 'start': hex(START), 'end': hex(END),
                   'bytes': END - START, 'body_sha256': sha(target), 'lsda': hex(lsda)},
        'compiled': {'body_path': 'body.bin', 'bytes': len(body), 'body_sha256': sha(body), 'relocations': rel,
                     'exception_table_hex': table.hex()},
        'result': {'bytes_outside_relocations': len(body) - fields, 'equal_outside_relocations': len(body) - fields,
                   'relocation_field_bytes': fields, 'raw_equal_bytes': raw, 'exception_table_bytes': len(table)},
        'not_reconstructed': '0x2762570 (774 B) is an opaque stand-in; only its call and the size of its result are used',
    }


def committed():
    doc = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    keep = ('offset', 'kind', 'width', 'addend', 'symbol')
    rel = [{k: r[k] for k in keep} for r in doc['compiled']['relocations']]
    return doc, ((HERE / 'body.bin').read_bytes(), rel, bytes.fromhex(doc['compiled']['exception_table_hex']))


def controls(node, body, relocs, table):
    target = node.elf.read(START, END - START)
    field = {i for r in relocs for i in range(r['offset'], r['offset'] + 4)}
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
    direct = next(i for i, r in enumerate(relocs) if r['symbol'] == 'hl_bole_l1::settle::quote')
    got = next(i for i, r in enumerate(relocs) if r['symbol'] == 'memcpy')
    swap = lambda i, name: relocs[:i] + [dict(relocs[i], symbol=name)] + relocs[i + 1:]
    cases = [('byte %#x' % i, target, flip(body, i), relocs, table) for i in range(len(body)) if i not in field]
    cases += [
        ('node call field', flip(target, relocs[direct]['offset']), body, relocs, table),
        ('short body', target, body[:-1], relocs, table),
        ('long body', target, body + b'\xcc', relocs, table),
        ('quote bound to insert', target, body, swap(direct, 'base::l1_map::L1Map::insert'), table),
        ('memcpy bound to sdallocx', target, body, swap(got, '_rjem_sdallocx'), table),
        ('dropped relocation', target, body, relocs[:direct] + relocs[direct + 1:], table),
        ('addend', target, body, relocs[:direct] + [dict(relocs[direct], addend=0)] + relocs[direct + 1:], table),
        ('exception table', target, body, relocs, flip(table, len(table) - 1)),
    ]
    for label, *case in cases:
        try:
            compare(node, *case)
        except ValueError:
            continue
        raise SystemExit('control not refused: ' + label)
    return len(cases)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ('--rebuild', '--self-test', '--write'):
        ap.add_argument(name, action='store_true')
    a = ap.parse_args(argv)
    node = Node()
    if a.write:
        parts = build()
        doc = records(node, *parts)
        (HERE / 'body.bin').write_bytes(parts[0])
        (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n', newline='\n')
    doc, parts = committed()
    if records(node, *parts) != doc:
        raise SystemExit('records.json does not follow from body.bin and the node')
    r = doc['result']
    print('0x%x..0x%x: %d B, %d/%d equal outside relocations, %d raw-equal, exception table %d B equal' % (
        START, END, END - START, r['equal_outside_relocations'], r['bytes_outside_relocations'], r['raw_equal_bytes'],
        r['exception_table_bytes']))
    if a.rebuild:
        if build() != parts:
            raise SystemExit('the rebuild differs from the committed body')
        print('rebuild: same body, relocations and exception table')
    if a.self_test:
        print('controls refused: %d' % controls(node, *parts))
    return 0


if __name__ == '__main__':
    sys.exit(main())
