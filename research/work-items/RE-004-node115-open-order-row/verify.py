"""Rebuild the #115 open-order row lookups and default with indexmap 2.10.0 and compare every byte outside relocations."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BUILD = ['cargo', '+1.95.0', 'build', '--release', '--locked', '--lib']
EMPTY = (9, 'EMPTY_COUNT17h', 0x64e71a8)
DATA = '.data.rel.ro.'
# RELA kind, symbol label, linked symbol address
BINDINGS = [EMPTY, (4, 'IndexMap$LT$K$C$V$C$S$GT$4hash17h', 0x2b6e540),
            (4, 'RawTable$LT$T$C$A$GT$4find17h', 0x26fe6d0), EMPTY, EMPTY,
            (2, DATA, 0x6446f28), (2, DATA, 0x6446f50), (9, 'Once4call', 0x64df9f0),
            (2, DATA, 0x644ac08), (9, 'panic_bounds_check', 0x64df620)]
# The out-of-line open-order cap check and two other functions call the first one.
FUNCTIONS = [
    ('row_compact17h', 0x2a8a770, 0x2a8a8df, BINDINGS, [0x2a82272, 0x22e598f, 0x2c76d11]),
    ('row_extended17h', 0x2a8a600, 0x2a8a76f, BINDINGS, [0x2b919bd]),
    ('OpenOrders$u20$as$u20$core..default..Default$GT$7default17h', 0x3d1e770, 0x3d1e79b, [], []),
]
SLOTS = {0x64e71a8: 0x64fd9b0, 0x64fd9b0: 0x3d1e770, 0x64df9f0: 0x5c87d50, 0x64df620: 0x1680cbf}
# Linked Location: path suffix, line, column
LOCATIONS = {0x6446f50: ('/library/std/src/sync/once.rs', 219, 20),
             0x644ac08: ('/indexmap/src/map.rs', 762, 26)}


def build():
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(BUILD, check=True, cwd=HERE, capture_output=True, env={**os.environ, 'CARGO_TARGET_DIR': out})
        (Path(out) / 'o').mkdir()
        subprocess.run(['ar', 'x', '--output', 'o', 'release/libopen_order_row.rlib'], check=True, cwd=out)
        return [f.read_bytes() for f in sorted((Path(out) / 'o').glob('*.o'))]


def extract(objects, label, length, bindings):
    obj, = [b for b in objects if any(s['name'].startswith('.text.') and label in s['name'] for s in sections(b))]
    secs = sections(obj)
    by = {s['name']: obj[s['offset']:s['offset']+s['size']] for s in secs if s['type'] != 8}
    names = by['.strtab']
    syms = []
    for n, info, _, idx, value, size in struct.iter_unpack('<IBBHQQ', by['.symtab']):
        name = secs[idx]['name'] if info & 15 == 3 else names[n:names.index(0, n)].decode()
        syms.append((name, info & 15, idx, value, size))
    (symbol, _, idx, value, size), = [s for s in syms if s[1] == 2 and label in s[0]]
    section = '.text.' + symbol
    body = by[section]
    require(secs[idx]['name'] == section and value == 0 and size == len(body) == length, 'source extent')
    rels = []
    rows = struct.iter_unpack('<QQq', by.get('.rela' + section, b''))
    for (off, info, addend), (kind, want, va) in zip(rows, bindings, strict=True):
        name, _, _, value, _ = syms[info >> 32]
        require((info & 0xffffffff, addend, value) == (kind, -4, 0) and want in name
                and body[off:off+4] == bytes(4), f'relocation at {off:#x}')
        if va in LOCATIONS:
            data = by[name]
            length, line, col = struct.unpack('<QII', data[8:24])
            (at, pinfo, padd), = struct.iter_unpack('<QQq', by['.rela' + name])
            psym = syms[pinfo >> 32]
            path = by[secs[psym[2]]['name']][psym[3]+padd:][:length].decode()
            suffix = LOCATIONS[va][0]
            # The registry directory carries the version; the node vendors it without one.
            require(at == 0 and (line, col) == LOCATIONS[va][1:]
                    and path.replace('indexmap-2.10.0', 'indexmap').endswith(suffix), 'source Location')
        rels.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, target_va=hex(va)))
    pairs = {(r['symbol'], r['target_va']) for r in rels}
    require(len(pairs) == len({a for a, _ in pairs}) == len({b for _, b in pairs}), 'symbol aliasing')
    return body, symbol, rels


def validate(body, target, start, rels):
    result = compare(body, target, rels)
    require(result['relocation_qualified'], 'non-relocation difference')
    for r in rels:
        require(0 <= r['offset'] <= len(target) - 4, 'relocation offset out of range')
        end = r['offset'] + 4
        require(start + end + struct.unpack_from('<i', target, end - 4)[0] == int(r['target_va'], 16), 'destination')
    return result


def main():
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    require('release: 1.95.0\n' in version and 'LLVM version: 22.1.2\n' in version, 'compiler')
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(image) == SHA, 'expected #115')
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s['flags'] & 2 and s['type'] != 8
              and s['address'] <= va and va + length <= s['address'] + s['size']]
        off = s['offset'] + va - s['address']
        return image[off:off+length]

    _, frames, _ = fde_extents(image)
    rela, = [s for s in secs if s['name'] == '.rela.dyn']
    relative = {a: (k, v) for a, k, v in struct.iter_unpack('<QQq', read(rela['address'], rela['size']))}
    for slot, va in SLOTS.items():
        require(relative[slot] == (8, va), 'relative slot')
    for va, (suffix, *place) in LOCATIONS.items():
        length, line, col = struct.unpack('<QII', read(va + 8, 16))
        require(relative[va][0] == 8 and [line, col] == place
                and read(relative[va][1], length).decode().endswith(suffix), 'linked Location')
    objects, again = build(), build()
    out, files = [], {}
    print('RE-004 #115', SHA)
    for label, start, end, bindings, callers in FUNCTIONS:
        frame, = [x for x in frames if x['start'] == start]
        require(frame['end'] == end and frame['section'] == '.text' and frame['lsda'] is None, 'target extent')
        for site in callers:
            opcode, disp = struct.unpack('<Bi', read(site, 5))
            require(opcode == 0xe8 and site + 5 + disp == start, 'caller')
        body, symbol, rels = extract(objects, label, end - start, bindings)
        require((body, symbol, rels) == extract(again, label, end - start, bindings), 'builds differ')
        target = read(start, end - start)
        result = validate(body, target, start, rels)
        for i in range(len(target)):
            changed = bytearray(target)
            changed[i] ^= 1
            try:
                validate(body, changed, start, rels)
            except ValueError:
                continue
            raise ValueError(f'surviving mutation at {i:#x}')
        out.append(dict(start=start, end=end, fde=frame['fde'], callers=[hex(c) for c in callers], symbol=symbol,
                        target_body_sha256=digest(target), source_body_sha256=digest(body), target_hex=target.hex(),
                        relocations=rels, comparison=result, rejected_bit_flips=len(target)))
        files[f'{start:x}.hex'] = body.hex()
        print(f'{start:#x}..{end:#x}', {k: v for k, v in result.items() if not k.endswith('offsets')})
    record = dict(target_sha256=SHA, build=BUILD, relative_slots={hex(k): hex(v) for k, v in SLOTS.items()},
                  locations={hex(k): v for k, v in LOCATIONS.items()},
                  sources={n: digest((HERE / n).read_bytes()) for n in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs')},
                  functions=out)
    files['records.json'] = json.dumps(record, indent=2)
    for name, text in files.items():
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_text(text + '\n')
        require((HERE / name).read_text() == text + '\n', name + ' drift')
    print('Two equal builds, every relocation bound, every single-byte mutation rejected')


if __name__ == '__main__':
    main()
