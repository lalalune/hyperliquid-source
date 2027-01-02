"""Rebuild #115 0x5569580 and 0x5569c10 with ThinLTO and compare every byte outside relocations."""
import json
import os
from pathlib import Path
import re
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
FUNCTIONS = [('request_compact17h', 0x5569580, 0x5569c06, 0x532fdcf),
             ('request_extended17h', 0x5569c10, 0x556a296, 0x532fd1f)]
BUILD = ['cargo', '+1.95.0', 'build', '--release', '--locked', '--offline', '--bin', 'roots']
# RELA kind, symbol label, linked symbol address, addend
REPORT = (9, 'report_overflow17h', 0x64e4ea8, -4)
ONCE = (9, 'Once4call', 0x64df9f0, -4)
PERP, PERP_FLAG = [(2, 'EMPTY_PERP17h', 0x64fda80, a) for a in (-4, 0x74)]
SPOT, SPOT_FLAG = [(2, 'EMPTY_SPOT17h', 0x64fd958, a) for a in (-4, 0x4c)]


def data(va):
    return (2, '.data.rel.ro.', va, -4)


BINDINGS = [
    (4, 'IndexMap$LT$K$C$V$C$S$GT$3get17h', 0x4716be0, -4), PERP_FLAG, PERP, PERP, PERP_FLAG,
    data(0x648c498), data(0x648c4c0), ONCE, data(0x6493948), REPORT, data(0x6493948), REPORT,
    (4, 'spot_user17h', 0x4716cc0, -4), SPOT_FLAG, SPOT, (2, '.LCPI', 0x459498, -4),
    SPOT, SPOT_FLAG, data(0x6476b20), data(0x6476b48), ONCE,
    data(0x6492e68), REPORT, data(0x6483fe0), REPORT,
    (9, 'NaiveDate25from_num_days_from_ce_opt17h', 0x64dfff0, -4), (2, '.LCPI', 0x4593d0, -4),
    (9, 'duration_from_seconds17h', 0x64e0f70, -4), (9, 'NaiveTime22overflowing_add_signed17h', 0x64e0f78, -4),
    (9, 'NaiveDate8add_days17h', 0x64e0aa0, -4), (9, 'memcmp', 0x64dfb50, -4),
    (2, 'anon.', 0x4679d0, -4), (2, 'anon.', 0x4679d0, 4), (2, 'anon.', 0x4679d0, 0),
    (4, 'L1Map$LT$K$C$V$GT$5entry17h', 0x4dcbc40, -4), (4, 'Entry$LT$K$C$V$GT$10or_default17h', 0x4da6390, -4),
    (4, 'binary_search_by17h', 0x57f4020, -4), (4, 'invalid_millis17h', 0x1567a50, -4),
]
SLOTS = {0x64e4ea8: 0x4524e40, 0x64df9f0: 0x5c87d50, 0x64dfff0: 0x1628f50, 0x64e0f70: 0x15ed960,
         0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0}
IMPORTS = {0x64dfb50: b'memcmp'}
# Literals compared with the bytes of the rebuilt object: 100.0, 5.0 and the calendar maximum
LITERALS = {0x459498: 8, 0x4593d0: 8, 0x4679d0: 12}
# Linked Location: path suffix, line, column
ONCE_RS = ('/library/std/src/sync/once.rs', 219, 20)
LOCATIONS = {0x648c4c0: ONCE_RS, 0x6476b48: ONCE_RS, 0x6493948: ('l1/src/qtys/impl_ntl.rs', 682, 1),
             0x6492e68: ('l1/src/scaled_vlm.rs', 16, 21), 0x6483fe0: ('l1/src/raw_vlm.rs', 17, 21)}


def build():
    with tempfile.TemporaryDirectory() as out:
        # The saved temporaries include the objects after ThinLTO, with relocations.
        env = {**os.environ, 'CARGO_TARGET_DIR': out, 'RUSTFLAGS': '-Csave-temps'}
        subprocess.run(BUILD, check=True, cwd=HERE, capture_output=True, env=env)
        return [f.read_bytes() for f in sorted((Path(out) / 'release/deps').glob('*.rcgu.o.rcgu.o'))]


def parse(obj):
    secs = sections(obj)
    content = [b'' if s['type'] == 8 else obj[s['offset']:s['offset']+s['size']] for s in secs]
    by = {s['name']: c for s, c in zip(secs, content)}
    names = by['.strtab']
    syms = []
    for n, info, _, idx, value, size in struct.iter_unpack('<IBBHQQ', by['.symtab']):
        name = secs[idx]['name'] if info & 15 == 3 else names[n:names.index(0, n)].decode()
        syms.append((name, info & 15, idx, value, size))
    return secs, content, by, syms


def defined(parsed, name):
    # Shared constants may be defined in another object of the same build.
    for p in parsed:
        for n, _, idx, value, _ in p[3]:
            if n == name and idx:
                return p, idx, value
    raise ValueError('undefined symbol ' + name)


def location(parsed, name):
    (secs, content, by, syms), idx, _ = defined(parsed, name)
    length, line, col = struct.unpack('<QII', content[idx][8:24])
    (at, info, addend), = struct.iter_unpack('<QQq', by['.rela' + secs[idx]['name']])
    _, _, where, value, _ = syms[info >> 32]
    require(at == 0, 'Location path')
    return content[where][value+addend:][:length].decode(), line, col


def extract(parsed, label, length):
    (secs, content, by, syms), = [p for p in parsed if any(t == 2 and label in n for n, t, *_ in p[3])]
    (symbol, _, idx, value, size), = [s for s in syms if s[1] == 2 and label in s[0]]
    section = '.text.' + symbol
    body = by[section]
    require(secs[idx]['name'] == section and value == 0 and size == len(body) == length, 'source extent')
    rels, literals = [], {}
    rows = struct.iter_unpack('<QQq', by['.rela' + section])
    for (off, info, addend), (kind, want, va, expected) in zip(rows, BINDINGS, strict=True):
        name, _, where, value, _ = syms[info >> 32]
        require((info & 0xffffffff, addend) == (kind, expected) and want in name
                and body[off:off+4] == bytes(4), f'relocation at {off:#x}')
        if va in LITERALS:
            # Constant pool labels are local to an object, so use this one if it has the symbol.
            if where:
                data_bytes, at = content[where], value
            else:
                (_, other, _, _), idx2, at = defined(parsed, name)
                data_bytes = other[idx2]
            literals[hex(va)] = data_bytes[at:at+LITERALS[va]].hex()
        else:
            require(value == 0, 'symbol offset')
        if LOCATIONS.get(va) == ONCE_RS:
            path, *place = location(parsed, name)
            require(path.endswith(ONCE_RS[0]) and tuple(place) == ONCE_RS[1:], 'source Location')
        rels.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, symbol_va=hex(va)))
    # Symbols and target objects pair one to one, except that the node holds two
    # equal copies of the once.rs Location that these objects store once.
    once = {hex(va) for va, row in LOCATIONS.items() if row == ONCE_RS}
    pairs = {(r['symbol'], 'once' if r['symbol_va'] in once else r['symbol_va']) for r in rels}
    require(len(pairs) == len({a for a, _ in pairs}) == len({b for _, b in pairs}), 'symbol aliasing')
    for r in rels:
        # An anonymous constant's name hashes its whole crate, not its contents.
        r['symbol'] = re.sub(r'^anon\.[0-9a-f]{32}\.\d+\.llvm\.\d+$', 'anon.llvm', r['symbol'])
    return body, symbol, rels, literals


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
    table, = [s for s in secs if s['name'] == '.dynsym']
    strings, = [s for s in secs if s['name'] == '.dynstr']
    for slot, name in IMPORTS.items():
        kind, addend = relative[slot]
        at, = struct.unpack('<I', read(table['address'] + 24 * (kind >> 32), 4))
        require((kind & 0xffffffff, addend) == (6, 0)
                and read(strings['address'] + at, len(name) + 1) == name + b'\0', 'imported slot')
    out, files = [], {}
    print('RE-004 #115', SHA)
    for label, start, end, site in FUNCTIONS:
        frame, = [x for x in frames if x['start'] == start]
        require(frame['end'] == end and frame['section'] == '.text' and frame['lsda'] is None, 'target extent')
        opcode, disp = struct.unpack('<Bi', read(site, 5))
        require(opcode == 0xe8 and site + 5 + disp == start, 'caller')
        body, symbol, rels, literals = extract(parsed, label, end - start)
        require((body, symbol, rels, literals) == extract(again, label, end - start), 'builds differ')
        require(literals == {hex(va): read(va, n).hex() for va, n in LITERALS.items()}, 'literal')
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
                        relocations=rels, literals=literals, comparison=result, rejected_bit_flips=len(target)))
        files[f'{start:x}.hex'] = body.hex()
        print(f'{start:#x}..{end:#x}', {k: v for k, v in result.items() if not k.endswith('offsets')})
    record = dict(target_sha256=SHA, build=BUILD, relative_slots={hex(k): hex(v) for k, v in SLOTS.items()},
                  locations={hex(k): v for k, v in LOCATIONS.items()},
                  sources={n: digest((HERE / n).read_bytes())
                           for n in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/bin/roots.rs')},
                  functions=out)
    files['records.json'] = json.dumps(record, indent=2)
    for name, text in files.items():
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_text(text + '\n')
        require((HERE / name).read_text() == text + '\n', name + ' drift')
    print('Two equal builds, every relocation bound, every single-byte mutation rejected')


if __name__ == '__main__':
    main()
