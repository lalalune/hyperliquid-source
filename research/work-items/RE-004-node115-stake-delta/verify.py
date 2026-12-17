"""Rebuild #115 0x3c154d0 offline and compare every byte outside its relocations."""
import json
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
START, END = 0x3c154d0, 0x3c15802
RING, RING_END = 0x4561f70, 0x4561fd6
SOURCES = ['src/node115-fees/src/stake_delta.rs', 'src/node115-fees/src/referral_volume.rs']
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=on',
         '--crate-type=lib', '--crate-name=fees_probe', '--emit=obj', '-Ccodegen-units=16',
         '-Cllvm-args=-import-instr-limit=40']
# offset, RELA kind, linked address, symbol label, constant size (0 for code and Location)
BINDINGS = [
    (0x2a, 2, 0x453b70, '.rodata.cst16', 16),
    (0x4e, 2, 0x455bb0, '.rodata.cst16', 16),
    (0x56, 2, 0x4543c0, '.rodata.cst16', 16),
    (0x77, 4, 0x4716f00, 'stake_delta6lookup17h', 0),
    (0x119, 4, 0x4716f00, 'stake_delta6lookup17h', 0),
    (0x121, 2, 0x4592b0, '.rodata.cst8', 8),
    (0x1a2, 4, 0x4561f70, 'vec_deque21VecDeque$LT$T$C$A$GT$4iter17h', 0),
    (0x1aa, 2, 0x4592b0, '.rodata.cst8', 8),
    (0x254, 4, 0x37c6220, 'btree..map..Iter', 0),
    (0x25c, 2, 0x4592b0, '.rodata.cst8', 8),
    (0x289, 2, 0x646e990, '.data.rel.ro.', 0),
    (0x28f, 9, 0x64e4ea8, 'report_overflow17h', 0),
    (0x297, 2, 0x4592b0, '.rodata.cst8', 8),
]
CALLERS = {0x3c160c5: 0x3c15ba0, 0x3c16d3f: 0x3c16680}
SLOTS = {0x64e9638: START, 0x64e4ea8: 0x4524e40, 0x646e990: 0x43df4b}


def build():
    with tempfile.TemporaryDirectory() as out:
        subprocess.run([*FLAGS, '--out-dir', out, 'probe.rs'], check=True, cwd=HERE)
        return [f.read_bytes() for f in sorted(Path(out).glob('*.o'))]


def extract(obj, read):
    secs = sections(obj)
    content = [b'' if s['type'] == 8 else obj[s['offset']:s['offset']+s['size']] for s in secs]
    by = {s['name']: c for s, c in zip(secs, content)}
    names = by['.strtab']
    syms = []
    for n, info, _, idx, value, size in struct.iter_unpack('<IBBHQQ', by['.symtab']):
        # Section and compiler-local constant symbols are labelled by section.
        name = names[n:names.index(0, n)].decode()
        if 0 < idx < len(secs) and (info & 15 == 3 or name.startswith('.L')):
            name = secs[idx]['name']
        syms.append((name, info & 15, idx, value, size))
    (symbol, _, idx, value, size), = [s for s in syms if s[1] == 2 and '20incremental_discount17h' in s[0]]
    section = '.text.' + symbol
    body = by[section]
    require(secs[idx]['name'] == section and value == 0 and size == len(body) == END - START, 'source extent')
    rels = []
    rows = struct.iter_unpack('<QQq', by['.rela' + section])
    for (off, info, addend), (pos, kind, va, label, width) in zip(rows, BINDINGS, strict=True):
        name, _, at, value, _ = syms[info >> 32]
        require((off, info & 0xffffffff, addend) == (pos, kind, -4) and label in name
                and body[off:off+4] == bytes(4), f'relocation at {off:#x}')
        if width:
            require(content[at][value:value+width] == read(va, width), f'constant at {off:#x}')
        rels.append(dict(offset=off, width=4, kind=kind, addend=addend, symbol=name, target_va=hex(va)))
    return body, symbol, rels


def ring_body(objects):
    # The called ring iterator is alloc library code at this 56-byte row type.
    found = []
    for obj in objects:
        secs = sections(obj)
        for s in secs:
            if s['name'].startswith('.text._ZN5alloc') and 'VecDeque$LT$T$C$A$GT$4iter17h' in s['name']:
                require(all(r['name'] != '.rela' + s['name'] for r in secs), 'ring iterator relocations')
                found.append((s['name'][6:], obj[s['offset']:s['offset']+s['size']]))
    (symbol, body), = found
    return symbol, body


def validate(body, target, rels):
    result = compare(body, target, rels)
    require(result['relocation_qualified'], 'non-relocation difference')
    for off, _, va, _, _ in BINDINGS:
        require(START + off + 4 + struct.unpack_from('<i', target, off)[0] == va, 'linked destination')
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
    frame, = [f for f in frames if f['start'] == START]
    require(frame['end'] == END and frame['section'] == '.text' and frame['lsda'] is None, 'target extent')
    rela, = [s for s in secs if s['name'] == '.rela.dyn']
    rows = [r for r in struct.iter_unpack('<QQq', read(rela['address'], rela['size'])) if r[0] in SLOTS]
    require(sorted(rows) == sorted((a, 8, v) for a, v in SLOTS.items()), 'relative slots')
    require(read(0x43df4b, 23) == b'l1/src/qtys/impl_ntl.rs'
            and struct.unpack('<QII', read(0x646e998, 16)) == (23, 682, 1), 'diagnostic Location')
    for site, owner in CALLERS.items():
        raw = read(site, 6)
        require(raw[:2] == b'\xff\x15' and site + 6 + struct.unpack_from('<i', raw, 2)[0] == 0x64e9638, 'caller')
        require([f['start'] for f in frames if f['start'] <= site < f['end']] == [owner], 'caller extent')
    target = read(START, END - START)
    objects = build()
    require(objects == build(), 'inconsistent ET_REL objects')
    obj, = [b for b in objects if b'.text._ZN10fees_probe11stake_delta12StakeTracker20incremental_discount' in b]
    body, symbol, rels = extract(obj, read)
    ring_symbol, ring = ring_body(objects)
    ring_frame, = [f for f in frames if f['start'] == RING]
    require(ring_frame['end'] == RING_END and ring == read(RING, RING_END - RING), 'ring iterator body')
    result = validate(body, target, rels)
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(body, changed, rels)
        except ValueError:
            continue
        raise ValueError(f'surviving mutation at {i:#x}')
    record = dict(target_sha256=SHA, start=START, end=END, fde=frame['fde'],
                  callers={hex(k): hex(v) for k, v in CALLERS.items()},
                  relative_slots={hex(k): hex(v) for k, v in SLOTS.items()},
                  sources={s: digest((ROOT / s).read_bytes()) for s in SOURCES},
                  target_body_sha256=digest(target), source_body_sha256=digest(body), target_hex=target.hex(),
                  symbol=symbol, relocations=rels, comparison=result, rejected_bit_flips=len(target),
                  ring=dict(start=RING, end=RING_END, fde=ring_frame['fde'], symbol=ring_symbol,
                            body_sha256=digest(ring), raw_equal=True))
    for name, text in [('rebuilt.hex', body.hex() + '\n'), ('ring.hex', ring.hex() + '\n'),
                       ('records.json', json.dumps(record, indent=2) + '\n')]:
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name + ' drift')
    print('RE-004 #115', SHA, f'{START:#x}..{END:#x}')
    print(result)
    print('Two identical builds, seven constants equal, 818 single-byte mutations rejected')
    print('Ring iterator 0x4561f70..0x4561fd6 raw equal, no relocations')


if __name__ == '__main__':
    main()
