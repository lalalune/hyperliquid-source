"""Rebuild #115 0x543dc50 and 0x543e100 with indexmap 2.10.0 and compare every byte outside relocations."""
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
FUNCTIONS = [('users_compact17h', 0x543e100, 0x543e5a4, 0x5ab8064),
             ('users_extended17h', 0x543dc50, 0x543e0f4, 0x5ab81d4)]
BUILD = ['cargo', '+1.95.0', 'build', '--release', '--locked', '--lib']
DATA = '.data.rel.ro.'
# RELA kind, symbol label, linked symbol address, addend
REPORT = (9, 'report_overflow17h', 0x64e4ea8, -4)
ONCE = (9, 'Once4call', 0x64df9f0, -4)
PERP, PERP_FLAG = [(2, 'EMPTY_PERP17h', 0x64fda80, a) for a in (-4, 0x74)]
SPOT, SPOT_FLAG = [(2, 'EMPTY_SPOT17h', 0x64fd958, a) for a in (-4, 0x4c)]


def data(va):
    return (2, DATA, va, -4)


BINDINGS = [
    PERP, PERP_FLAG, (4, 'IndexMap$LT$K$C$V$C$S$GT$4hash17h', 0x4717440, -4),
    (4, 'RawTable$LT$T$C$A$GT$4find17h', 0x3ee6740, -4), PERP, PERP_FLAG,
    PERP_FLAG, data(0x648c498), data(0x648c4c0), ONCE, PERP, PERP, PERP_FLAG,
    data(0x6493948), REPORT, PERP, data(0x6493948), REPORT, PERP,
    (4, 'spot_user17h', 0x4716cc0, -4), SPOT_FLAG, SPOT, SPOT, SPOT_FLAG, data(0x6476b20), data(0x6476b48), ONCE,
    data(0x6492e68), REPORT, data(0x6483fe0), REPORT, data(0x64aa3c8), REPORT,
    (2, 'anon.', 0x6493b30, -4), (9, 'panic_bounds_check', 0x64df620, -4),
]
SLOTS = {0x64e4ea8: 0x4524e40, 0x64df9f0: 0x5c87d50, 0x64df620: 0x1680cbf}
# Linked Location: path suffix, line, column
ONCE_RS = ('/library/std/src/sync/once.rs', 219, 20)
LOCATIONS = {0x648c4c0: ONCE_RS, 0x6476b48: ONCE_RS, 0x6493b30: ('/indexmap/src/map.rs', 762, 26),
             0x6493948: ('l1/src/qtys/impl_ntl.rs', 682, 1), 0x64aa3c8: ('l1/src/qtys/impl_ntl.rs', 682, 1),
             0x6492e68: ('l1/src/scaled_vlm.rs', 16, 21), 0x6483fe0: ('l1/src/raw_vlm.rs', 17, 21)}
# Library Locations that the rebuilt objects must also name
LIBRARY = {va for va, row in LOCATIONS.items() if row[0].startswith('/')}


def build():
    with tempfile.TemporaryDirectory() as out:
        subprocess.run(BUILD, check=True, cwd=HERE, capture_output=True, env={**os.environ, 'CARGO_TARGET_DIR': out})
        (Path(out) / 'o').mkdir()
        subprocess.run(['ar', 'x', '--output', 'o', 'release/libuser_slice_volume.rlib'], check=True, cwd=out)
        return [f.read_bytes() for f in sorted((Path(out) / 'o').glob('*.o'))]


def parse(obj):
    secs = sections(obj)
    content = [b'' if s['type'] == 8 else obj[s['offset']:s['offset']+s['size']] for s in secs]
    by = {s['name']: c for s, c in zip(secs, content)}
    names = by['.strtab']
    syms = []
    for n, info, _, idx, value, size in struct.iter_unpack('<IBBHQQ', by['.symtab']):
        if info & 15 == 3 and not 0 <= idx < len(secs):
            raise ValueError('symbol section index out of range')
        name = secs[idx]['name'] if info & 15 == 3 else names[n:names.index(0, n)].decode()
        syms.append((name, info & 15, idx, value, size))
    return secs, content, by, syms


def location(parsed, name):
    # The Location may be defined in another object of the same build.
    (secs, content, by, syms), idx = next((p, idx) for p in parsed for n, _, idx, _, _ in p[3] if n == name and idx)
    length, line, col = struct.unpack('<QII', content[idx][8:24])
    (at, info, addend), = struct.iter_unpack('<QQq', by['.rela' + secs[idx]['name']])
    _, _, where, value, _ = syms[info >> 32]
    require(at == 0, 'Location path')
    # The registry directory carries the version; the node vendors it without one.
    path = content[where][value+addend:][:length].decode().replace('indexmap-2.10.0', 'indexmap')
    return path, line, col


def extract(parsed, label, length):
    (secs, _, by, syms), = [p for p in parsed if any(t == 2 and label in n for n, t, *_ in p[3])]
    (symbol, _, idx, value, size), = [s for s in syms if s[1] == 2 and label in s[0]]
    section = '.text.' + symbol
    body = by[section]
    require(secs[idx]['name'] == section and value == 0 and size == len(body) == length, 'source extent')
    rels = []
    rows = struct.iter_unpack('<QQq', by['.rela' + section])
    for (off, info, addend), (kind, want, va, expected) in zip(rows, BINDINGS, strict=True):
        name, _, _, value, _ = syms[info >> 32]
        require((info & 0xffffffff, addend, value) == (kind, expected, 0) and want in name
                and body[off:off+4] == bytes(4), f'relocation at {off:#x}')
        if va in LIBRARY:
            path, *place = location(parsed, name)
            require(path.endswith(LOCATIONS[va][0]) and tuple(place) == LOCATIONS[va][1:], 'source Location')
        rels.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, symbol_va=hex(va)))
    # Symbols and target objects pair one to one, except that the node holds two
    # equal copies of the once.rs Location that these objects store once.
    once = {hex(va) for va, row in LOCATIONS.items() if row == ONCE_RS}
    pairs = {(r['symbol'], 'once' if r['symbol_va'] in once else r['symbol_va']) for r in rels}
    require(len(pairs) == len({a for a, _ in pairs}) == len({b for _, b in pairs}), 'symbol aliasing')
    return body, symbol, rels


def validate(body, target, start, rels):
    result = compare(body, target, rels)
    require(result['relocation_qualified'], 'non-relocation difference')
    for r in rels:
        disp = struct.unpack_from('<i', target, r['offset'])[0]
        require(start + r['offset'] + disp == int(r['symbol_va'], 16) + r['addend'], 'linked destination')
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
    parsed, again = [parse(o) for o in build()], [parse(o) for o in build()]
    out, files = [], {}
    print('RE-004 #115', SHA)
    for label, start, end, site in FUNCTIONS:
        frame, = [x for x in frames if x['start'] == start]
        require(frame['end'] == end and frame['section'] == '.text' and frame['lsda'] is None, 'target extent')
        opcode, disp = struct.unpack('<Bi', read(site, 5))
        require(opcode == 0xe8 and site + 5 + disp == start, 'caller')
        body, symbol, rels = extract(parsed, label, end - start)
        require((body, symbol, rels) == extract(again, label, end - start), 'builds differ')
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
        out.append(dict(start=start, end=end, fde=frame['fde'], caller=hex(site), symbol=symbol,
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
