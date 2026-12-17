#!/usr/bin/env python3
"""Describe the relocations of registered Serde bodies from freshly rebuilt objects.

Reads only compiler output and the registry, never the target. Build the census
harnesses first (see README.md), then run: extract.py <build-root> > symbols.json
"""
import collections
import functools
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
COMPONENTS = ('action-dispatch', 'action-wire', 'orderbook', 'risk')


def stem(name):
    return re.sub(r'17h[0-9a-f]{16}E.*', '', re.sub(r'^\.text\.(unlikely\.)?', '', name))


@functools.lru_cache(None)
def parse(path):
    """Minimal ET_REL reader with extended section indexes."""
    o = Path(path).read_bytes()
    shoff = struct.unpack_from('<Q', o, 40)[0]
    count, names_at = struct.unpack_from('<HH', o, 60)
    zero = struct.unpack_from('<IIQQQQIIQQ', o, shoff)
    count, names_at = count or zero[5], zero[6] if names_at == 0xffff else names_at
    heads = [struct.unpack_from('<IIQQQQIIQQ', o, shoff + 64 * i) for i in range(count)]
    text = lambda base, at: o[base + at:o.index(b'\0', base + at)].decode('utf8', 'replace')
    table = next(h for h in heads if h[1] == 2)
    extended = next((h for h in heads if h[1] == 18), None)
    symbols = []
    for i in range(table[5] // 24):
        name, info, _, index, value, size = struct.unpack_from('<IBBHQQ', o, table[4] + 24 * i)
        if index == 0xffff and extended:
            index = struct.unpack_from('<I', o, extended[4] + 4 * i)[0]
        elif index >= 0xff00:
            index = -1
        symbols.append((text(heads[table[6]][4], name), info & 15, index, value, size))
    relocations = {h[7]: [(at, info & 0xffffffff, info >> 32, add) for at, info, add
                          in struct.iter_unpack('<QQq', o[h[4]:h[4] + h[5]])] for h in heads if h[1] == 4}
    return {'names': [text(heads[names_at][4], h[0]) for h in heads], 'heads': heads, 'symbols': symbols,
            'relocations': relocations, 'data': [b'' if h[1] == 8 else o[h[4]:h[4] + h[5]] for h in heads]}


@functools.lru_cache(None)
def functions(path):
    with open(path, 'rb') as handle:
        if handle.read(4) != b'\x7fELF':  # save-temps also leaves LLVM bitcode with this suffix
            return {}
    obj, out = parse(path), {}
    for name, kind, index, value, size in obj['symbols']:
        if kind == 2 and index > 0 and size:
            out[name] = (index, value, obj['data'][index][value:value + size],
                         [(a - value, k, s, add) for a, k, s, add in obj['relocations'].get(index, ())
                          if value <= a < value + size])
    return out


@functools.lru_cache(None)
def definitions(directory):
    out = {}
    for path in sorted(glob.glob(directory + '/*.o')):
        for name in functions(path):
            out.setdefault(name, path)
    return out


def describe(path, owner, symbol, addend, bodies):
    obj = parse(path)
    name, kind, index, value, _ = obj['symbols'][symbol]
    section = obj['names'][index] if index > 0 else ''
    if index <= 0 or section.startswith('.text'):
        if index > 0:
            at = value + (addend + 4 if kind == 3 else 0)
            home, name = path, next((n for n, f in functions(path).items() if f[:2] == (index, at)), name)
        else:
            home = definitions(os.path.dirname(path)).get(name)
        out = {'code': stem(name) or section}
        if home and name in functions(home):
            _, _, body, rows = functions(home)[name]
            masked = bytearray(body)
            for at, *_ in rows:
                masked[at:at + 4] = bytes(4)
            # Strings used by the helper tell apart copies with equal instructions.
            literals = set()
            inner = parse(home)
            for at, rk, s, add in rows:
                n, t, i, v, z = inner['symbols'][s]
                if i > 0 and inner['names'][i].startswith('.rodata') and i not in inner['relocations']:
                    literals.add(inner['data'][i][v + add + 4:][:18].hex())
            key = hashlib.sha256(bytes(masked) + repr([r[0] for r in rows]).encode()).hexdigest()[:16]
            if literals:
                key += '-' + hashlib.sha256(repr(sorted(literals)).encode()).hexdigest()[:8]
            bodies[key] = {'name': stem(name), 'masked': masked.hex(), 'fields': [r[0] for r in rows],
                           'literals': sorted(literals)}
            out['body'] = key
        return out
    data, rows = obj['data'][index], obj['relocations'].get(index, [])
    at, entry = value + addend + 4, obj['heads'][index][9]
    if '.cst' in section:
        return {'pool': data[at:at + entry].hex()}
    if section.startswith('.rodata') and not rows:
        return {'bytes': data[at:].hex()}
    if section.startswith('.rodata'):
        base = functions(path)[owner][1]
        return {'jump': [[a - at, obj['symbols'][s][3] + add - (a - at) - base] for a, _, s, add in sorted(rows) if a >= at]}
    if section.startswith('.data.rel.ro') and at == 0 and len(rows) * 16 == len(data) and all(r[0] % 16 == 0 for r in rows):
        strings = []
        for a, _, s, add in sorted(rows):
            _, _, i, v, _ = obj['symbols'][s]
            if i <= 0:
                return {'unresolved': 'table of imported strings'}
            size = struct.unpack_from('<Q', data, a + 8)[0]
            strings.append(obj['data'][i][v + add:v + add + size].decode())
        return {'table': strings}
    return {'unresolved': section.split('.llvm.')[0][:60]}


def names_only(window):
    """25-byte description writers: the masked operand is the only evidence for their name.

    RE-007-alt-visitor-description-witness handles these with outside evidence.
    """
    return window['end'] - window['start'] == 25


def main(root):
    frozen = HERE / 'previous.json'
    registry = json.loads((frozen if frozen.exists() else ROOT / 'research/byte-windows.json').read_text())
    wanted = collections.defaultdict(list)
    for window in registry['windows']:
        if window['component'] in COMPONENTS and not window.get('dependency') and window.get('relocations') \
                and not window.get('comparison_mode') and not names_only(window):
            wanted[window['source']['body_sha256']].append(window)
    found = collections.defaultdict(list)
    for path in sorted(glob.glob(f'{root}/*/x86_64-unknown-linux-gnu/release/deps/*.o') + glob.glob(f'{root}/byte-census/*.o')):
        for name, (_, _, body, _) in functions(path).items():
            digest = hashlib.sha256(body).hexdigest()
            if digest in wanted:
                found[digest].append((path, name))
    cache, bodies, rows, skipped = {}, {}, [], collections.Counter()
    for digest, windows in wanted.items():
        for window in windows:
            record = window['relocations']
            if record['path'] not in cache:
                cache[record['path']] = json.loads((ROOT / record['path']).read_text())
            value = cache[record['path']]
            for key in record['pointer'][:-1]:
                value = value[key]
            symbol = (value.get('symbol') or value.get('compiled_symbol') or '') if isinstance(value, dict) else ''
            # Prefer the window's own census harness. Generic symbols such as <&T as Debug>::fmt
            # share a stem, so without the exact symbol the stem must be unique.
            own = re.sub(r'^RE-001-node115-first-party-|-census$', '', record['path'].split('/')[2])
            pool = [c for c in found[digest] if f'/{own}-' in c[0] or f'/{own}-census/' in c[0]] or \
                [c for c in found[digest] if own.endswith('consolidation')]
            same = [c for c in pool if c[1] == re.sub(r'^\.text\.(unlikely\.)?', '', symbol)] or \
                [c for c in pool if stem(c[1]) == stem(symbol)]
            if not same or len({c[1] for c in same}) > 1:
                skipped[own] += 1
                continue
            options = []
            for path, name in same[:1] + [c for c in found[digest] if c not in same]:
                fields = [{'offset': a, 'kind': k, 'addend': add, **describe(path, name, s, add, bodies)}
                          for a, k, s, add in functions(path)[name][3]]
                # An alternative must have the same data operands; only its callees may differ.
                data = [f for f in fields if 'code' not in f]
                callees = [(f['offset'], f.get('body', f['code'])) for f in fields if 'code' in f]
                if not options:
                    first = data
                elif data != first or any(f.get('unresolved') for f in data) or callees in seen:
                    continue
                seen = [callees] if not options else seen + [callees]
                options.append({'symbol': stem(name), 'fields': fields})
            rows.append({'id': window['id'], 'body_sha256': digest, 'options': options})
    rows.sort(key=lambda r: r['id'])
    json.dump({'schema_version': 1, 'bodies': dict(sorted(bodies.items())), 'windows': rows}, sys.stdout,
              separators=(',', ':'), ensure_ascii=False)
    print()
    print('not described:', dict(skipped), file=sys.stderr)


if __name__ == '__main__':
    main(sys.argv[1])
