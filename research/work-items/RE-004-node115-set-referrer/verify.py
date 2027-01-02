"""Rebuild #115 0x3c17590 with ThinLTO and compare every byte outside relocations."""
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
START, END, LABEL = 0x3c17590, 0x3c17fb9, '12set_referrer12set_referrer17h'
# The callers reach the function through this slot.
SLOT, CALLERS = 0x64e50b0, (0x23853f9, 0x2c1b715, 0x532ec09, 0x532ecc9, 0x5514c88, 0x552ada8)
BUILD = ['cargo', '+1.95.0', 'build', '--release', '--locked', '--offline', '--bin', 'roots']
MEMCMP = (9, 'memcmp', 0x64dfb50, -4)
RESUME = (4, '_Unwind_Resume', 0x63f0a50, -4)
SEARCH = 'VecDeque$LT$T$C$A$GT$16binary_search_by17h'
# RELA kind, symbol label, linked symbol address, addend
BINDINGS = [
    MEMCMP, (4, SEARCH, 0x455c290, -4), (4, 'IndexMap$LT$K$C$V$C$S$GT$4hash17h', 0x4717440, -4),
    (4, 'RawTable$LT$T$C$A$GT$4find17h', 0x3ee6280, -4), (4, 'set_referrer10or_default17h', 0x4717c50, -4), MEMCMP,
    (4, SEARCH, 0x4556550, -4), (4, 'drop_in_place$LT$set_referrer..Failure$GT$', 0x3d08df0, -4),
    (4, 'vec..spec_from_iter..SpecFromIter', 0x3dd5bb0, -4),
    (4, 'IntoIter$LT$K$C$V$C$A$GT$10dying_next17h', 0x3905a40, -4), (4, SEARCH, 0x455a260, -4),
    (4, 'BTreeMap$LT$K$C$V$GT$$u20$as$u20$core..iter..traits..collect..FromIterator', 0x387c8c0, -4),
    (4, 'BTreeMap$LT$K$C$V$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h', 0x392d8d0, -4),
    (4, 'VecDeque$LT$T$C$A$GT$10insert_mut17h', 0x4546480, -4), (9, '_rjem_sdallocx', 0x64df4a0, -4), MEMCMP,
    (4, 'VacantEntry$LT$K$C$V$C$A$GT$12insert_entry17h', 0x3705790, -4), (2, 'anon.', 0x7c624d, -4),
    (2, 'anon.', 0x647dc88, -4), (9, '4core6option13expect_failed', 0x64df770, -4), RESUME, RESUME,
]
SLOTS = {SLOT: START, 0x64df4a0: 0x635de30, 0x64df770: 0x1680bd0}
# Imported functions: the slot filled by the loader and its symbol
IMPORTS = {0x64dfb50: b'memcmp'}
LITERALS = {0x7c624d: 20}
# Linked Location: path suffix, line, column. Ours is the same expect call in another file.
LOCATIONS = {0x647dc88: ('base/src/l1_map/entry.rs', 64, 17)}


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
    return next((p, idx, value) for p in parsed for n, _, idx, value, _ in p[3] if n == name and idx)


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
            require(at + LITERALS[va] <= len(data_bytes), 'literal extent')
            literals[hex(va)] = data_bytes[at:at+LITERALS[va]].hex()
        else:
            require(value == 0, 'symbol offset')
        rels.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, symbol_va=hex(va)))
    pairs = {(r['symbol'], r['symbol_va']) for r in rels}
    require(len(pairs) == len({a for a, _ in pairs}) == len({b for _, b in pairs}), 'symbol aliasing')
    for r in rels:
        # An anonymous constant's name hashes its whole crate, not its contents.
        r['symbol'] = re.sub(r'anon\.[0-9a-f]{32}\.(\d+)\.llvm\.\d+$', r'anon.\1', r['symbol'])
    table = '.gcc_except_table.' + symbol
    require('.rela' + table not in by, 'exception table relocations')
    return body, symbol, rels, literals, by[table]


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
    dynsym, dynstr = (read(s['address'], s['size']) for n in ('.dynsym', '.dynstr') for s in secs if s['name'] == n)
    for slot, name in IMPORTS.items():
        info, addend = relative[slot]
        at, = struct.unpack_from('<I', dynsym, (info >> 32) * 24)
        require((info & 0xffffffff, addend) == (6, 0) and dynstr[at:dynstr.index(0, at)] == name, 'import slot')
    for va, (suffix, *place) in LOCATIONS.items():
        length, line, col = struct.unpack('<QII', read(va + 8, 16))
        require(relative[va][0] == 8 and [line, col] == place
                and read(relative[va][1], length).decode().endswith(suffix), 'linked Location')
    parsed, again = [parse(o) for o in build()], [parse(o) for o in build()]
    print('RE-004 #115', SHA)
    frame, = [x for x in frames if x['start'] == START]
    require(frame['end'] == END and frame['section'] == '.text' and frame['lsda'], 'target extent')
    for site in CALLERS:
        opcode, disp = struct.unpack('<Hi', read(site, 6))
        require(opcode == 0x15ff and site + 6 + disp == SLOT, 'caller')
    body, symbol, rels, literals, table = extract(parsed, LABEL, END - START)
    require((body, symbol, rels, literals, table) == extract(again, LABEL, END - START), 'builds differ')
    require(literals == {hex(va): read(va, n).hex() for va, n in LITERALS.items()}, 'literal')
    require(table == read(frame['lsda'], len(table)), 'exception table')
    target = read(START, END - START)
    result = validate(body, target, START, rels)
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(body, changed, START, rels)
        except ValueError:
            continue
        raise ValueError(f'surviving mutation at {i:#x}')
    out = [dict(start=START, end=END, fde=frame['fde'], callers=[hex(c) for c in CALLERS], symbol=symbol,
                target_body_sha256=digest(target), source_body_sha256=digest(body), target_hex=target.hex(),
                relocations=rels, literals=literals,
                exception_table=dict(address=hex(frame['lsda']), hex=table.hex()), comparison=result, rejected_bit_flips=len(target))]
    files = {f'{START:x}.hex': body.hex()}
    print(f'{START:#x}..{END:#x}', {k: v for k, v in result.items() if not k.endswith('offsets')})
    record = dict(target_sha256=SHA, build=BUILD, relative_slots={hex(k): hex(v) for k, v in SLOTS.items()},
                  locations={hex(k): v for k, v in LOCATIONS.items()},
                  sources={n: digest((HERE / n).read_bytes())
                           for n in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/l1_map.rs', 'src/bin/roots.rs')},
                  functions=out)
    files['records.json'] = json.dumps(record, indent=2)
    for name, text in files.items():
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_text(text + '\n')
        require((HERE / name).read_text() == text + '\n', name + ' drift')
    print('Two equal builds, every relocation bound, every single-byte mutation rejected')


if __name__ == '__main__':
    main()
