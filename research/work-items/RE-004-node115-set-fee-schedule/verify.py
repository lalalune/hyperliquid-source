"""Rebuild #115 0x3c18a80 with ThinLTO and compare every byte outside relocations."""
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
START, END, LABEL = 0x3c18a80, 0x3c193c5, '16set_fee_schedule17h'
# The callers reach the function through this slot.
SLOT, CALLERS = 0x64e6b88, (0x28d3a49, 0x5392b0f, 0x539d92f)
BUILD = ['cargo', '+1.95.0', 'build', '--release', '--locked', '--offline', '--bin', 'roots']
MALLOC, FREE = (9, '_rjem_malloc', 0x64df480, -4), (9, '_rjem_sdallocx', 0x64df4a0, -4)
ALLOC_ERROR = (9, '5alloc7raw_vec12handle_error', 0x64df498, -4)
MEMCPY = (9, 'memcpy', 0x64df508, -4)
DROP = (4, 'drop_in_place$LT$set_fee_schedule..Schedule$GT$', 0x3d0c310, -4)
DROP_TIERS = (4, 'drop_in_place$LT$set_fee_schedule..Tiers$GT$', 0x3d0a800, -4)
DROP_WEIGHTS = (4, 'drop_in_place$LT$set_fee_schedule..Weights$GT$', 0x3d118d0, -4)
DROP_OPTION = (4, 'Option$LT$set_fee_schedule..Weights$GT$', 0x3cedf90, -4)
IN_CLEANUP = (9, '9panicking16panic_in_cleanup', 0x64df4c0, -4)
RESUME = (4, '_Unwind_Resume', 0x63f0a50, -4)
# RELA kind, symbol label, linked symbol address, addend
BINDINGS = [
    ALLOC_ERROR, MALLOC, ALLOC_ERROR, MALLOC, (4, 'Clone$GT$5clone13clone_subtree17h', 0x391d340, -4),
    (4, 'VecDeque$LT$T$C$A$GT$$u20$as$u20$core..clone..Clone$GT$5clone17h', 0x457ee00, -4),
    ALLOC_ERROR, MALLOC, MEMCPY, FREE, FREE, MEMCPY, (4, 'set_fee_schedule5check5valid17h', 0x36a1c20, -4),
    DROP, MEMCPY, DROP, FREE, (4, 'IntoIter$LT$K$C$V$C$A$GT$10dying_next17h', 0x3905690, -4), FREE,
    (2, 'anon.', 0x646f278, -4), (9, '4core6option13unwrap_failed', 0x64df830, -4), MEMCPY, RESUME,
    DROP, FREE, DROP_TIERS, DROP_WEIGHTS, FREE, RESUME, DROP_WEIGHTS, DROP_TIERS, IN_CLEANUP, FREE,
    DROP_TIERS, DROP_OPTION, FREE, RESUME, IN_CLEANUP,
]
SLOTS = {SLOT: START, 0x64df480: 0x6355830, 0x64df4a0: 0x635de30, 0x64df498: 0x141e264, 0x64df830: 0x1680c10,
         0x64df4c0: 0x1680cab}
# Imported functions: the slot filled by the loader and its symbol
IMPORTS = {0x64df508: b'memcpy'}
# Linked Location: path suffix, line, column
LOCATIONS = {0x646f278: ('library/alloc/src/collections/btree/map.rs', 306, 46)}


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
    if len(by) != len(secs):
        raise ValueError('duplicate section name')
    names = by['.strtab']
    syms = []
    for n, info, _, idx, value, size in struct.iter_unpack('<IBBHQQ', by['.symtab']):
        name = secs[idx]['name'] if info & 15 == 3 else names[n:names.index(0, n)].decode()
        syms.append((name, info & 15, idx, value, size))
    return secs, content, by, syms


def extract(parsed, label, length):
    (secs, content, by, syms), = [p for p in parsed if any(t == 2 and label in n for n, t, *_ in p[3])]
    (symbol, _, idx, value, size), = [s for s in syms if s[1] == 2 and label in s[0]]
    section = '.text.' + symbol
    body = by[section]
    require(secs[idx]['name'] == section and value == 0 and size == len(body) == length, 'source extent')
    rels = []
    rows = struct.iter_unpack('<QQq', by['.rela' + section])
    for (off, info, addend), (kind, want, va, expected) in zip(rows, BINDINGS, strict=True):
        name, _, where, value, _ = syms[info >> 32]
        require((info & 0xffffffff, addend) == (kind, expected) and want in name
                and body[off:off+4] == bytes(4), f'relocation at {off:#x}')
        require(value == 0, 'symbol offset')
        rels.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, symbol_va=hex(va)))
    pairs = {(r['symbol'], r['symbol_va']) for r in rels}
    require(len(pairs) == len({a for a, _ in pairs}) == len({b for _, b in pairs}), 'symbol aliasing')
    for r in rels:
        # An anonymous constant's name hashes its whole crate, not its contents.
        r['symbol'] = re.sub(r'anon\.[0-9a-f]{32}\.(\d+)\.llvm\.\d+$', r'anon.\1', r['symbol'])
    table = '.gcc_except_table.' + symbol
    require('.rela' + table not in by, 'exception table relocations')
    return body, symbol, rels, by[table]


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
    body, symbol, rels, table = extract(parsed, LABEL, END - START)
    require((body, symbol, rels, table) == extract(again, LABEL, END - START), 'builds differ')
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
                relocations=rels,
                exception_table=dict(address=hex(frame['lsda']), hex=table.hex()), comparison=result, rejected_bit_flips=len(target))]
    files = {f'{START:x}.hex': body.hex()}
    print(f'{START:#x}..{END:#x}', {k: v for k, v in result.items() if not k.endswith('offsets')})
    record = dict(target_sha256=SHA, build=BUILD, relative_slots={hex(k): hex(v) for k, v in SLOTS.items()},
                  locations={hex(k): v for k, v in LOCATIONS.items()},
                  sources={n: digest((HERE / n).read_bytes())
                           for n in ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'src/check.rs', 'src/l1_map.rs', 'src/bin/roots.rs')},
                  functions=out)
    files['records.json'] = json.dumps(record, indent=2)
    for name, text in files.items():
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_text(text + '\n')
        require((HERE / name).read_text() == text + '\n', name + ' drift')
    print('Two equal builds, every relocation bound, every single-byte mutation rejected')


if __name__ == '__main__':
    main()
