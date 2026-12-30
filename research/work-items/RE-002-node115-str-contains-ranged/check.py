"""RE-002. Compare core <&str as Pattern>::is_contained_in, built from harness/, with node #115 0x1531e30.

check.py                        replay records.json and body.bin against the target
check.py --build DIR [--write]  compile harness/ in a new DIR, compare, then replay
check.py --register             write the window
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as U  # noqa: E402

require = U.require
NAME = '15is_contained_in'
# start: extent, value type, first call site
SHARD = 'research/byte-windows/dep-rust-core-str-contains.json'
TARGETS = {0x1531e30: (1186, 'literal &str needles of 4 and 26 bytes', 0x153501e)}
CALLERS = (0x153501e, 0x15360e5)
USED = {}
PC32, PLT32, GOTPCREL = 2, 4, 9


def cargo(folder, *flags):
    deps = folder / 'target/release/deps'
    for path in deps.glob('str_contains-*'):
        path.unlink()
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder / 'target'), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet', '--jobs', '4', '--manifest-path',
                    str(HERE / 'harness/Cargo.toml'), '--', *flags], env=env, check=True, stderr=subprocess.DEVNULL)
    out = folder / 'objects'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    for path in deps.glob('str_contains-*.rcgu.o'):
        shutil.move(path, out / path.name)
    for path in (folder / 'target').rglob('*.bc'):
        path.unlink()
    return [U.Object(p.read_bytes()) for p in sorted(out.iterdir()) if p.read_bytes()[:4] == b'\x7fELF']


def pointed(o, shndx, at):
    """What a data operand holds: an owned static, a Location, a vtable, or the bytes from there."""
    data, rels, section = o.section(shndx), o.relocations(shndx), o.section_name(shndx)
    if section.startswith('.data.') and not section.startswith('.data.rel.ro'):
        return dict(static=section, at=at, holds=data.hex())
    if 'switch.table' in section:  # default address for each chain
        out = []
        for k in range(0, len(data), 8):
            kind, symbol, addend = rels[k]
            require(kind == U.R_64, 'pointer')
            text = o.section(o.syms[symbol][2])[o.syms[symbol][3] + addend:]
            fixed = re.search(r'\.cst(\d+)$', o.section_name(o.syms[symbol][2]))
            out.append((text[:int(fixed[1])] if fixed else text.split(b'\0')[0]).decode())
        return dict(table=out)
    if at in rels and rels[at][0] == PC32:  # jump table: offsets of the arms in the function
        arms, k = [], 0
        while at + 4 * k in rels and rels[at + 4 * k][0] == PC32:
            _, symbol, addend = rels[at + 4 * k]
            require(o.section_name(o.syms[symbol][2]).startswith('.text'), 'arm')
            arms.append(o.syms[symbol][3] + addend - 4 * k)
            k += 1
        return dict(jump=arms)
    if at in rels:
        kind, symbol, addend = rels[at]
        require(kind == U.R_64, 'pointer')
        ref, off = o.syms[symbol][2], o.syms[symbol][3] + addend
        size, line, column = struct.unpack_from('<QII', data, at + 8)
        return dict(location=[o.section(ref)[off:off+size].decode(), line, column])
    if at + 24 in rels:
        return dict(vtable=data[at:at+24].hex())
    if '.str' in section:  # merged strings, each ends with its NUL
        return dict(bytes=data[at:data.index(b'\0', at) + 1].hex())
    return dict(bytes=data[at:].hex())


def collect(folder):
    objects = cargo(folder)
    rows = [(o, n, i, a, s) for o in objects for n, i, a, s in o.functions()]
    sizes = {size for size, *_ in TARGETS.values()}
    ours = {r[4]: r for r in rows if any(NAME in x for x in r[1]) and r[4] in sizes}
    require(sorted(ours) == sorted(size for size, *_ in TARGETS.values()), f'extents {sorted(ours)}')
    docs, code = {}, b''
    for start, (size, *_) in TARGETS.items():
        docs[f'{start:#x}'], body = function(objects, rows, ours[size])
        code += body
    return dict(target_sha256=U.SHA256, functions=docs), code


def function(objects, rows, row):
    o, names, i, off, size = row
    require(off == 0, 'one function in the section')
    body, bodies, syms = o.section(i), {}, {}
    for p, n, j, a, s in rows:
        for x in n:
            bodies.setdefault(x.split('.llvm.')[0], []).append((p, j, a, s))
    for p in objects:
        for x in p.syms:
            if 0 < x[2] < 0xff00 and x[1] != 3:
                syms.setdefault(p.text(x[0]), (p, x[2], x[3]))
    fields, helpers = [], {}
    for at, (kind, s, addend) in sorted(o.relocations(i).items()):
        field = dict(offset=at, kind=kind, addend=addend)
        name, sort, shndx, value = o.text(o.syms[s][0]), *o.syms[s][1:4]
        section = o.section_name(shndx) if 0 < shndx < 0xff00 else ''
        data = kind == PC32 and not section.startswith('.text')
        p, n, v = (o, shndx, value) if shndx else syms.get(name, (None, 0, 0))
        if data and not p.section_name(n).startswith('.text'):
            field.update(pointed(p, n, v + addend + 4))
        else:
            local = section.startswith('.text')
            field['symbol'] = (named(o, shndx, value + (addend + 4 if sort == 3 else 0)) if local else name).split('.llvm.')[0]
        fields.append(field)
    for f in fields:
        if 'bytes' in f:
            f['bytes'] = f['bytes'][:2 * USED[f['offset']]]
    for f in fields:
        x = f.get('symbol')
        if x in bodies and x not in helpers:
            helpers[x] = []
            for p, j, a, s in bodies[x]:
                code, spans = p.body(j, a, s)
                entry = dict(body=code.hex(), fields=[list(z) for z in spans])
                if entry not in helpers[x]:
                    helpers[x].append(entry)
    frame = o.frame(i, 0)
    unwind = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in U.FIELDS}
    relocations = [{k: f[k] for k in ('offset', 'kind', 'addend')} for f in fields]
    return dict(size=size, fields=fields, helpers=helpers, unwind=json.loads(json.dumps(unwind)), relocations=relocations), body


def named(o, shndx, value):
    return next(n[0] for n, j, a, _ in o.functions() if j == shndx and a == value)


class Node:
    def __init__(self):
        self.image = U.load_target()
        self.data = data = self.image.data
        self.sections = U.sections(data)
        self.relative, self.imports = {}, {}
        dyn = self.section('.dynsym')
        strings = self.section('.dynstr')
        for name in ('.rela.dyn', '.rela.plt'):
            rela = self.section(name)
            for at in range(0, len(rela), 24):
                slot, info, addend = struct.unpack_from('<QQq', rela, at)
                if info & 0xffffffff == 8:
                    self.relative[slot] = addend
                elif info >> 32:
                    n, = struct.unpack_from('<I', dyn, 24 * (info >> 32))
                    self.imports[slot] = strings[n:strings.index(b'\0', n)].decode()

    def section(self, name):
        s, = [s for s in self.sections if s['name'] == name]
        return self.data[s['offset']:s['offset'] + s['size']]

    def section_of(self, va):
        return next(s['name'] for s in self.sections if s['address'] and s['address'] <= va < s['address'] + s['size'] and s['name'] != '.tbss')

    def at(self, va, size):
        s, = [s for s in self.sections if s['address'] and s['address'] <= va < s['address'] + s['size'] and s['name'] != '.tbss']
        off = s['offset'] + va - s['address']
        return self.data[off:off+size]


def location(node, va):
    size, line, column = struct.unpack('<QII', node.at(va + 8, 16))
    return [node.at(node.relative[va], size).decode(), line, column]


def crate_path(path):
    return re.sub(r'^.*/([^/]+?)(-\d[\d.]*)?(/src/.*)$', r'\1\3', path)


def check(START, doc, body, node, quiet=False):
    SIZE, content, site = TARGETS[START]
    require(len(body) == SIZE == doc['size'], 'identity')
    require(node.image.fdes[START] is not None and node.image.frame(START)['range'] == SIZE, 'extent')
    code, placed, masked = node.image.body(START, SIZE), bytearray(body), set()
    for f in doc['fields']:
        span = set(range(f['offset'], f['offset'] + 4))
        require(f['kind'] in (PC32, PLT32, GOTPCREL) and not span & masked, 'field')
        masked |= span
    for k in masked:
        placed[k] = code[k]
    require(bytes(placed) == code, 'code outside the fields')
    places, cells = {}, []
    for f in doc['fields']:
        at = f['offset']
        value, = struct.unpack_from('<i', code, at)
        dest = START + at + 4 + value
        if f['kind'] == GOTPCREL:
            if dest in node.imports:
                require(node.imports[dest] == f['symbol'], f"import {f['symbol']}")
                continue
            dest = node.relative[dest]
        if 'jump' in f:
            arms = struct.unpack(f"<{len(f['jump'])}i", node.at(dest, 4 * len(f['jump'])))
            require([dest + a - START for a in arms] == f['jump'], 'jump table')
        elif 'table' in f:
            for k, text in enumerate(f['table']):
                require(node.at(node.relative[dest + 8 * k], len(text)) == text.encode(), 'table entry')
        elif 'location' in f:
            path, line, column = location(node, dest)
            mine = f['location']
            require([crate_path(path), line, column] == [crate_path(mine[0]), *mine[1:]], f'Location {path}')
            cells.append((dest, path, line, column))
        elif 'static' in f:
            base = dest - f['at']
            places.setdefault(f['static'], set()).add(base)
            require(node.section_of(base) == '.data' and base in node.relative, 'static with an initializer')
            require(node.at(base + 8, len(f['holds']) // 2 - 8) == bytes.fromhex(f['holds'])[8:], 'initial state')
        elif 'vtable' in f:
            require(node.at(dest, 24) == bytes.fromhex(f['vtable']) and {dest + 24, dest + 32} <= node.relative.keys(), 'vtable')
        elif 'bytes' in f:
            text = bytes.fromhex(f['bytes'])
            require(node.at(dest, len(text)) == text, 'constant')
        else:
            places.setdefault(f['symbol'], set()).add(dest)
    require(all(len(v) == 1 for v in places.values()), 'one place for each callee')
    owner = {}
    for name, (dest,) in places.items():
        owner.setdefault(dest, []).append(name)
    require(all(len(v) == 1 for v in owner.values()), 'one callee for each place')
    equal, other = [], []
    for name, versions in doc['helpers'].items():
        dest, = places[name]
        size = node.image.frame(dest)['range'] if dest in node.image.fdes else 0
        same = False
        for helper in versions:
            mine = bytearray.fromhex(helper['body'])
            if len(mine) == size:
                theirs = bytearray(node.image.body(dest, size))
                for a, n in helper['fields']:
                    mine[a:a+n] = theirs[a:a+n] = bytes(n)
                same |= mine == theirs
        (equal if same else other).append((dest, size, sorted({len(h['body']) // 2 for h in versions}), name))
    want = node.image.frame(START)
    have = json.loads(json.dumps({k: v.hex() if isinstance(v, bytes) else v for k, v in want.items() if k in U.FIELDS}))
    require(have == doc['unwind'], 'unwind record')
    if quiet:
        return
    raw = sum(a == b for a, b in zip(body, code))
    print(f"{START:#x} {SIZE} bytes, {raw} raw equal, {SIZE - len(masked)} outside fields, all equal; "
          f"{len(doc['fields'])} fields; CFI, CIE, personality, LSDA equal")
    for cell in sorted(set(cells)):
        print('Location', hex(cell[0]), *cell[1:])
    print('callees', len([p for p in places if not p.startswith('.data')]), 'compiled here', len(doc['helpers']), 'equal outside their fields', len(equal))
    for title, rows in ('equal', equal), ('not compared', other):
        for dest, size, sizes, name in sorted(rows):
            print(f"  {title} {dest:#x} {size} here {'/'.join(map(str, sizes))} {name[:100]}")
    for site in CALLERS:
        op, near = struct.unpack('<Bi', node.at(site, 5))
        require(op == 0xe8 and site + 5 + near == START, 'caller')
    print('called at', *[f'{s:#x}' for s in CALLERS], f'; value type {content}')


def controls(START, doc, body, node):
    """Each changed byte outside the fields and each exchanged pair of callees is rejected."""
    SIZE = TARGETS[START][0]
    fixed = set(range(SIZE)) - {f['offset'] + k for f in doc['fields'] for k in range(4)}
    code = node.image.body(START, SIZE)
    require(all(body[k] == code[k] for k in fixed), 'fixed bytes')
    rejected = 0
    trials = []
    for k in sorted(fixed)[::97]:
        changed = bytearray(body)
        changed[k] ^= 1
        trials.append((doc, bytes(changed)))
    calls = [f for f in doc['fields'] if 'symbol' in f and f['kind'] == PLT32]
    for a, b in zip(calls, calls[1:]):
        if a['symbol'] != b['symbol']:
            swap = json.loads(json.dumps(doc))
            for f in swap['fields']:
                if f['offset'] == a['offset']:
                    f['symbol'] = b['symbol']
            trials.append((swap, body))
    for key in 'bytes', 'location', 'vtable', 'static', 'table', 'jump':
        for f in [f for f in doc['fields'] if key in f]:
            swap = json.loads(json.dumps(doc))
            g, = [g for g in swap['fields'] if g['offset'] == f['offset']]
            if key == 'location':
                g[key][1] += 1
            elif key == 'static':
                g['at'] += 8
            elif key == 'jump':
                g[key][0] += 1
            elif key == 'table':
                g[key][0] += 'x'
            else:
                g[key] = f'{int(g[key][:2], 16) ^ 1:02x}' + g[key][2:]
            trials.append((swap, body))
    for d, b in trials:
        try:
            check(START, d, b, node, quiet=True)
        except ValueError:
            rejected += 1
    require(rejected == len(trials), 'a control was accepted')
    return rejected


def register(doc, code, node):
    from vaults_registry_i3925 import load, upsert_windows
    js, binary = ((HERE / n).relative_to(ROOT).as_posix() for n in ('records.json', 'body.bin'))
    windows, taken, at = [], load()['windows'], 0
    for start, (size, content, _) in TARGETS.items():
        window = dict(id=f'node115-str-contains-ranged-{start:x}', component='foundation', dependency='rust-core', target='node115', start=start, end=start + size,
                      label=f'core (rustc-1.95.0-sysroot) <&str as core::str::pattern::Pattern>::is_contained_in, needle length narrowed by its literal callers ({start:#x})',
                      target_body_sha256=U.hashlib.sha256(node.image.body(start, size)).hexdigest(),
                      source=dict(path=binary, encoding='binary', offset=at, length=size,
                                  body_sha256=U.hashlib.sha256(code[at:at+size]).hexdigest()),
                      source_kind='rustc 1.95.0 build of sysroot core generic code in a harness crate', boundary_basis='Complete #115 FDE; CFI, LSDA and referents agree',
                      evidence=js, relocations=dict(path=js, pointer=['functions', f'{start:#x}', 'relocations']))
        hits = [w['id'] for w in taken if w['target'] == 'node115' and w['start'] < start + size and w['end'] > start]
        require(hits in ([], [window['id']]), f'already registered {hits}')
        windows.append(window)
        at += size
    index = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    if SHARD not in index['shards']:
        (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[]), separators=(',', ':')) + '\n', encoding="utf-8")
        index['shards'].append(SHARD)
        (ROOT / 'research/byte-windows.json').write_text(json.dumps(index, separators=(',', ':')) + '\n', encoding="utf-8")
    upsert_windows(windows, shard=SHARD, evidence={n: U.hashlib.sha256((ROOT / n).read_bytes()).hexdigest() for n in (js, binary)})
    print('registered', *[w['id'] for w in windows])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    ap.add_argument('--control', type=Path, help='negative control: same source with -Ccodegen-units=16')
    args = ap.parse_args()
    if args.control:
        rows = [(n, s) for o in cargo(args.control.resolve(), '-Ccodegen-units=16') for n, i, a, s in o.functions()]
        sizes = sorted({s for n, s in rows if any(NAME in x for x in n)})
        print('control -Ccodegen-units=16: is_contained_in bodies of', *sizes, 'bytes')
        require(1186 not in sizes, 'the control must not reproduce 0x1531e30')
        return
    js, binary = HERE / 'records.json', HERE / 'body.bin'
    if args.build:
        doc, code = collect(args.build.resolve())
        text = json.dumps(doc, separators=(',', ':')) + '\n'
        if args.write:
            js.write_text(text, encoding="utf-8")
            binary.write_bytes(code)
        require(js.read_text(encoding="utf-8") == text and binary.read_bytes() == code, 'the build differs from the stored result')
    doc, code, node = json.loads(js.read_text(encoding="utf-8")), binary.read_bytes(), Node()
    require(doc['target_sha256'] == U.SHA256 and [int(k, 16) for k in doc['functions']] == list(TARGETS), 'identity')
    print('node #115', U.SHA256)
    at = rejected = 0
    for start, (size, *_) in TARGETS.items():
        part, body = doc['functions'][f'{start:#x}'], code[at:at+size]
        check(start, part, body, node)
        rejected += controls(start, part, body, node)
        at += size
    require(at == len(code), 'length')
    print('bytes', at, 'controls rejected', rejected)
    if args.register:
        register(doc, code, node)


if __name__ == '__main__':
    main()
