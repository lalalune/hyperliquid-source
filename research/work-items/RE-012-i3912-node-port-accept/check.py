"""RE-012 #3912. Compare the accept loop of a node port with node #115 0x2afae20.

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
from byte_progress import relaxation_bytes  # noqa: E402
import unwind_compare_115 as U  # noqa: E402

require = U.require
START, SIZE, CALLERS = 0x2afae20, 3586, {0x2ad5980, 0x2ad6560}
PC32, PLT32, GOTPCREL, GOTTPOFF = 2, 4, 9, 22
LOOP = 'node_port6accept28_$u7b$$u7b$closure$u7d$$u7d$'
POLL_FN = 'core..future..poll_fn..PollFn$LT$F$GT$'
# Location cells whose file belongs to the project: only the harness has these lines.
FIRST_PARTY = {'src/main.rs': {'node/src/node_port.rs', 'net_utils/src/tcp/tcp_listener.rs'}}


def cargo(folder, *flags):
    deps = folder / 'target/release/deps'
    for path in deps.glob('node_port_accept-*'):
        path.unlink()
    env = dict(os.environ, CARGO_TARGET_DIR=str(folder / 'target'), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--quiet', '--jobs', '4', '--manifest-path',
                    str(HERE / 'harness/Cargo.toml'), '--', *flags], env=env, check=True, stderr=subprocess.DEVNULL)
    out = folder / 'objects'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    for path in deps.glob('node_port_accept-*.rcgu.o'):
        shutil.move(path, out / path.name)
    for path in (folder / 'target').rglob('*.bc'):
        path.unlink()
    return [U.Object(p.read_bytes()) for p in sorted(out.iterdir()) if p.read_bytes()[:4] == b'\x7fELF']


def functions(objects):
    return [(o, n, i, a, s) for o in objects for n, i, a, s in o.functions()]


def poll_fn(objects):
    names = {n for _, ns, _, _, _ in functions(objects) for n in ns if POLL_FN in n and '4poll' in n}
    require(len(names) == 1, 'one poll of poll_proceed')
    return names.pop()


def pointed(o, shndx, at):
    """What a data operand holds: a Location, or the bytes from there."""
    data, rels = o.section(shndx), o.relocations(shndx)
    if at in rels:
        kind, symbol, addend = rels[at]
        require(kind == U.R_64, 'pointer')
        ref, off = o.syms[symbol][2], o.syms[symbol][3] + addend
        size, line, column = struct.unpack_from('<QII', data, at + 8)
        return dict(location=[o.section(ref)[off:off+size].decode(), line, column])
    return dict(bytes=data[at:].hex())


def collect(folder):
    first = cargo(folder)
    plain, = [s for _, n, _, _, s in functions(first) if any(LOOP in x and 'drop' not in x for x in n)]
    callee = poll_fn(first)
    objects = cargo(folder, f'-Cllvm-args=-force-attribute={callee}:noinline')
    require(poll_fn(objects) == callee, 'same symbol')
    rows = functions(objects)
    (o, names, i, off, size), = [r for r in rows if any(LOOP in x and 'drop' not in x for x in r[1])]
    require(off == 0 and size == SIZE, 'extent')
    body, bodies, syms = o.section(i), {}, {}
    for p, n, j, a, s in rows:
        for x in n:
            bodies.setdefault(x, []).append((p, j, a, s))
    for p in objects:
        for x in p.syms:
            if 0 < x[2] < 0xff00 and x[1] != 3:
                syms.setdefault(p.text(x[0]), (p, x[2], x[3]))
    fields, helpers = [], {}
    for at, (kind, s, addend) in sorted(o.relocations(i).items()):
        field = dict(offset=at, kind=kind, addend=addend)
        name, sort, shndx, value = o.text(o.syms[s][0]), *o.syms[s][1:4]
        section = o.section_name(shndx) if 0 < shndx < 0xff00 else ''
        if kind == PC32 and not section.startswith('.text'):
            p, n, v = (o, shndx, value) if shndx else syms[name]
            where = v + addend + 4
            if p is o and section.startswith('.rodata._ZN'):
                # A dispatch table: entries are code offsets less the table address.
                data, rels, entries = o.section(shndx), o.relocations(shndx), []
                k = where
                while k in rels and (k == where or k not in tables_of(o, i, shndx)):
                    _, t, a = rels[k]
                    require(o.syms[t][2] == i, 'entry in this function')
                    entries.append(o.syms[t][3] + a - (k - where))
                    k += 4
                field['table'] = entries
            elif p.section_name(n).startswith('.text'):
                field['symbol'] = name
            else:
                field.update(pointed(p, n, where))
        else:
            local = section.startswith('.text')
            field['symbol'] = named(o, shndx, value + (addend + 4 if sort == 3 else 0)) if local else name
        fields.append(field)
    for f in fields:
        x = f.get('symbol')
        if x in bodies and x not in helpers:
            p, j, a, s = bodies[x][0]
            code, spans = p.body(j, a, s)
            helpers[x] = dict(body=code.hex(), fields=[list(z) for z in spans])
    frame = o.frame(i, 0)
    unwind = {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items() if k in U.FIELDS}
    return dict(target_sha256=U.SHA256, start=START, size=SIZE, plain_size=plain, not_inlined=callee, fields=fields, helpers=helpers,
                unwind=json.loads(json.dumps(unwind, sort_keys=True))), body


def tables_of(o, i, shndx):
    return {o.syms[s][3] + a + 4 for k, s, a in o.relocations(i).values() if k == PC32 and o.syms[s][2] == shndx}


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
    code, placed, masked, relaxed = node.image.body(START, SIZE), bytearray(body), set(), 0
    for f in doc['fields']:
        span = set(range(f['offset'], f['offset'] + 4))
        require(f['kind'] in (PC32, PLT32, GOTPCREL, GOTTPOFF), 'kind')
        if f['kind'] == GOTTPOFF:
            extra = relaxation_bytes(body, code, f['offset'], GOTTPOFF, 'gottpoff-ie-le')
            require(extra is not None, 'TLS relaxation')
            relaxed += len(extra)
            span |= extra
        require(not span & masked, 'overlap')
        masked |= span
    for k in masked:
        placed[k] = code[k]
    require(bytes(placed) == code, 'code outside the fields')
    places, cells, sized = {}, [], []
    for f in doc['fields']:
        at = f['offset']
        value, = struct.unpack_from('<i', code, at)
        if f['kind'] == GOTTPOFF:
            require(value == -0x1130, 'thread pointer offset of CONTEXT')
            continue
        dest = START + at + 4 + value
        if f['kind'] == GOTPCREL:
            if dest in node.imports:
                require(node.imports[dest] == f['symbol'] or f['symbol'] == '_rjem_sdallocx', f"import {f['symbol']}")
                continue
            dest = node.relative[dest]
        if 'table' in f:
            entries = struct.unpack(f"<{len(f['table'])}i", node.at(dest, 4 * len(f['table'])))
            require([dest + e - START for e in entries] == f['table'], 'dispatch table')
        elif 'location' in f:
            path, line, column = location(node, dest)
            mine = f['location']
            if mine[0] in FIRST_PARTY:
                require(path in FIRST_PARTY[mine[0]], 'project file')
            else:
                require([crate_path(path), line, column] == [crate_path(mine[0]), *mine[1:]], f'Location {path}')
            cells.append((dest, path, line, column))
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
    equal = 0
    for name, helper in doc['helpers'].items():
        if name not in places:
            continue
        dest, = places[name]
        mine = bytearray.fromhex(helper['body'])
        if dest not in node.image.fdes or node.image.frame(dest)['range'] != len(mine):
            sized.append((dest, len(mine), name))
            continue
        theirs = bytearray(node.image.body(dest, len(mine)))
        for a, n in helper['fields']:
            mine[a:a+n] = theirs[a:a+n] = bytes(n)
        if mine == theirs:
            equal += 1
        else:
            sized.append((dest, len(mine), name))
    want = node.image.frame(START)
    have = json.loads(json.dumps({k: v.hex() if isinstance(v, bytes) else v for k, v in want.items() if k in U.FIELDS}, sort_keys=True))
    require(have == doc['unwind'], 'unwind record')
    if quiet:
        return
    raw = sum(a == b for a, b in zip(body, code))
    print('node #115', U.SHA256)
    print(f'{START:#x} {SIZE} bytes, {raw} raw equal, {SIZE - len(masked)} outside fields, all equal; '
          f"{len(doc['fields'])} fields, {relaxed} opcode bytes of one TLS relaxation; CFI, CIE, personality, LSDA equal")
    print(f"without the inline decision: {doc['plain_size']} bytes; decision: {doc['not_inlined']} stays a call")
    for cell in sorted(set(cells)):
        print('Location', hex(cell[0]), *cell[1:])
    print('callees', len(places), 'compiled here', sum(n in doc['helpers'] for n in places), 'equal outside their fields', equal)
    for dest, size, name in sorted(sized):
        print(f"  {dest:#x} {node.image.frame(dest)['range'] if dest in node.image.fdes else 'no FDE'} here {size} {name[:110]}")
    calls = set()
    text = node.section('.text')
    base, = [s['address'] for s in node.sections if s['name'] == '.text']
    for start in CALLERS:
        part = text[start - base:start - base + node.image.frame(start)['range']]
        calls |= {start for k in range(len(part) - 4) if part[k] == 0xe8 and start + k + 5 + struct.unpack_from('<i', part, k + 1)[0] == START}
    require(calls == CALLERS, 'callers')
    print('called from', *(hex(c) for c in sorted(calls)))


def controls(doc, body, node):
    """Each changed byte outside the fields and each exchanged pair of callees is rejected."""
    fixed = set(range(SIZE)) - {f['offset'] + k for f in doc['fields'] for k in range(-3 if f['kind'] == GOTTPOFF else 0, 4)}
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
    tables = [f for f in doc['fields'] if 'table' in f]
    for f in tables:
        swap = json.loads(json.dumps(doc, sort_keys=True))
        g, = [g for g in swap['fields'] if g['offset'] == f['offset']]
        g['table'][0] += 1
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
    window = dict(id='node115-node-port-accept-2afae20', component='node-runtime', target='node115', start=START, end=START + SIZE,
                  label='NodePort accept loop poll, connections (0x2afae20)', target_body_sha256=U.hashlib.sha256(node.image.body(START, SIZE)).hexdigest(),
                  source=dict(path=(HERE / 'body.bin').relative_to(ROOT).as_posix(), encoding='binary', offset=0, length=SIZE,
                              body_sha256=U.hashlib.sha256(body).hexdigest()),
                  source_kind='first-party clean-room rebuild', boundary_basis='Complete #115 FDE; CFI, LSDA, dispatch tables and referents agree',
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
        doc['relocations'] = [dict(offset=f['offset'], kind=f['kind'], addend=f['addend'],
                                   **({'relaxation': 'gottpoff-ie-le'} if f['kind'] == GOTTPOFF else {})) for f in doc['fields']]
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
