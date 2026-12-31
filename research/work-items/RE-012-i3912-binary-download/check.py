"""RE-012 #3912. Compare the binary download step with node #115 0x15a12e0.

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
START, SIZE, SLOT, CALLER = 0x15a12e0, 3393, 0x64e1440, 0x5a35f50
PC32, PLT32, GOTPCREL = 2, 4, 9
NAME = 'binary_download5fetch17h'


def cargo(folder, *flags):
    deps = folder / 'target/release/deps'
    for path in deps.glob('binary_download-*'):
        path.unlink()
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder / 'target'), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet', '--jobs', '4', '--manifest-path',
                    str(HERE / 'harness/Cargo.toml'), '--', *flags], env=env, check=True, stderr=subprocess.DEVNULL)
    out = folder / 'objects'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    for path in deps.glob('binary_download-*.rcgu.o'):
        shutil.move(path, out / path.name)
    for path in (folder / 'target').rglob('*.bc'):
        path.unlink()
    return [U.Object(p.read_bytes()) for p in sorted(out.iterdir()) if p.read_bytes()[:4] == b'\x7fELF']


def pointed(o, shndx, at):
    """What a data operand holds: an owned static, a Location, a vtable, or the bytes from there."""
    data, rels, section = o.section(shndx), o.relocations(shndx), o.section_name(shndx)
    if section.startswith('.data.') and not section.startswith('.data.rel.ro'):
        return dict(static=section, at=at, holds=data.hex())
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
    (o, names, i, off, size), = [r for r in rows if any(NAME in x for x in r[1])]
    require(off == 0 and size == SIZE, f'extent {size}')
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
    return dict(target_sha256=U.SHA256, start=START, size=SIZE, fields=fields, helpers=helpers, unwind=json.loads(json.dumps(unwind, sort_keys=True))), body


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
        return self.data[s['offset'] + va - s['address']:][:size]


def location(node, va):
    size, line, column = struct.unpack('<QII', node.at(va + 8, 16))
    return [node.at(node.relative[va], size).decode(), line, column]


def crate_path(path):
    return re.sub(r'^.*/([^/]+?)(-\d[\d.]*)?(/src/.*)$', r'\1\3', path)


def check(doc, body, node, quiet=False):
    require(doc['target_sha256'] == U.SHA256 and doc['start'] == START and len(body) == SIZE == doc['size'], 'identity')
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
        if 'location' in f:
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
    have = json.loads(json.dumps({k: v.hex() if isinstance(v, bytes) else v for k, v in want.items() if k in U.FIELDS}, sort_keys=True))
    require(have == doc['unwind'], 'unwind record')
    if quiet:
        return
    raw = sum(a == b for a, b in zip(body, code))
    print('node #115', U.SHA256)
    print(f"{START:#x} {SIZE} bytes, {raw} raw equal, {SIZE - len(masked)} outside fields, all equal; "
          f"{len(doc['fields'])} fields; CFI, CIE, personality, LSDA equal")
    for cell in sorted(set(cells)):
        print('Location', hex(cell[0]), *cell[1:])
    print('callees', len([p for p in places if not p.startswith('.data')]), 'compiled here', len(doc['helpers']), 'equal outside their fields', len(equal))
    for title, rows in ('equal', equal), ('not compared', other):
        for dest, size, sizes, name in sorted(rows):
            print(f"  {title} {dest:#x} {size} here {'/'.join(map(str, sizes))} {name[:100]}")
    require(node.relative[SLOT] == START, 'slot')
    base, = [s['address'] for s in node.sections if s['name'] == '.text']
    part = node.section('.text')[CALLER - base:][:node.image.frame(CALLER)['range']]
    sites = [CALLER + k for k in range(len(part) - 5) if part[k:k+2] == b'\xff\x15' and CALLER + k + 6 + struct.unpack_from('<i', part, k + 2)[0] == SLOT]
    require(sites != [], 'caller')
    print('called through', hex(SLOT), 'in', hex(CALLER), 'at', *map(hex, sites))


def controls(doc, body, node):
    """Each changed byte outside the fields and each exchanged pair of callees is rejected."""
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
            swap = json.loads(json.dumps(doc, sort_keys=True))
            for f in swap['fields']:
                if f['offset'] == a['offset']:
                    f['symbol'] = b['symbol']
            trials.append((swap, body))
    for key in 'bytes', 'location', 'vtable', 'static':
        for f in [f for f in doc['fields'] if key in f]:
            swap = json.loads(json.dumps(doc, sort_keys=True))
            g, = [g for g in swap['fields'] if g['offset'] == f['offset']]
            if key == 'location':
                g[key][1] += 1
            elif key == 'static':
                g['at'] += 8
            else:
                g[key] = f'{int(g[key][:2], 16) ^ 1:02x}' + g[key][2:]
            trials.append((swap, body))
    for d, b in trials:
        try:
            check(d, b, node, quiet=True)
        except ValueError:
            rejected += 1
    require(rejected == len(trials), 'a control was accepted')
    return rejected


def register(doc, body, node):
    from vaults_registry_i3925 import load, upsert_windows
    hits = [w['id'] for w in load()['windows'] if w['target'] == 'node115' and w['start'] < START + SIZE and w['end'] > START]
    window = dict(id='node115-binary-download-15a12e0', component='node-runtime', target='node115', start=START, end=START + SIZE,
                  label='Binary download with signature and hash check (0x15a12e0)', target_body_sha256=U.hashlib.sha256(node.image.body(START, SIZE)).hexdigest(),
                  source=dict(path=(HERE / 'body.bin').relative_to(ROOT).as_posix(), encoding='binary', offset=0, length=SIZE,
                              body_sha256=U.hashlib.sha256(body).hexdigest()),
                  source_kind='first-party clean-room rebuild', boundary_basis='Complete #115 FDE; CFI, LSDA and referents agree',
                  evidence=(HERE / 'records.json').relative_to(ROOT).as_posix(),
                  relocations=dict(path=(HERE / 'records.json').relative_to(ROOT).as_posix(), pointer=['relocations']))
    require(hits in ([], [window['id']]), f'already registered {hits}')
    upsert_windows([window], shard='research/byte-windows/fp-node-runtime.json',
                   evidence={(HERE / n).relative_to(ROOT).as_posix(): U.hashlib.sha256((HERE / n).read_bytes()).hexdigest()
                             for n in ('records.json', 'body.bin')})
    print('registered', window['id'])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    js, binary = HERE / 'records.json', HERE / 'body.bin'
    if args.build:
        doc, body = collect(args.build.resolve())
        doc['relocations'] = [{k: f[k] for k in ('offset', 'kind', 'addend')} for f in doc['fields']]
        text = json.dumps(doc, separators=(',', ':'), sort_keys=True) + '\n'
        if args.write:
            js.write_text(text)
            binary.write_bytes(body)
        require(js.read_text() == text and binary.read_bytes() == body, 'the build differs from the stored result')
    doc, body, node = json.loads(js.read_text()), binary.read_bytes(), Node()
    check(doc, body, node)
    print('controls rejected', controls(doc, body, node))
    if args.register:
        register(doc, body, node)


if __name__ == '__main__':
    main()
