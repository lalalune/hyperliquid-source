"""Rebuild #115 0x3c154d0 and 0x3c15810 offline and compare every byte outside relocations."""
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
RING, RING_END = 0x4561f70, 0x4561fd6
SOURCES = ['src/node115-fees/src/stake_delta.rs', 'src/node115-fees/src/referral_volume.rs']
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=on',
         '--crate-type=lib', '--crate-name=fees_probe', '--emit=obj', '-Ccodegen-units=2']
# offset, RELA kind, linked address, symbol label, constant size (0 for code and Location)
ONE, FF, FE_HEAD, FE_TAIL = [(va, '.rodata.cst%d' % n, n) for va, n in
                             [(0x4592b0, 8), (0x453b70, 16), (0x4543c0, 16), (0x455bb0, 16)]]
LOOKUP = (0x4716f00, 'stake_delta6lookup17h', 0)
TREE = (0x37c6220, 'tree_next17h', 0)
LOCATION = (0x646e990, '.data.rel.ro.', 0)
REPORT = (0x64e4ea8, 'report_overflow17h', 0)
FUNCTIONS = [
    dict(start=0x3c154d0, end=0x3c15802, label='20incremental_discount17h', slot=0x64e9638,
         callers={0x3c160c5: 0x3c15ba0, 0x3c16d3f: 0x3c16680},
         bindings=[(0x2a, 2, *FF), (0x4e, 2, *FE_TAIL), (0x56, 2, *FE_HEAD), (0x77, 4, *LOOKUP),
                   (0x119, 4, *LOOKUP), (0x121, 2, *ONE), (0x1a2, 4, RING, 'vec_deque21VecDeque$LT$T$C$A$GT$4iter17h', 0),
                   (0x1aa, 2, *ONE), (0x254, 4, *TREE), (0x25c, 2, *ONE), (0x289, 2, *LOCATION),
                   (0x28f, 9, *REPORT), (0x297, 2, *ONE)]),
    dict(start=0x3c15810, end=0x3c15b93, label='17referrer_fraction17h', slot=0x64e9640,
         callers={0x3c16362: 0x3c15ba0, 0x3c1708a: 0x3c16680},
         bindings=[(0x21, 4, *LOOKUP), (0x79, 2, *ONE), (0x184, 4, *TREE), (0x1ba, 2, *LOCATION),
                   (0x1c0, 9, *REPORT), (0x1f6, 2, *ONE), (0x24a, 2, *FF), (0x274, 2, *FE_TAIL),
                   (0x27c, 2, *FE_HEAD), (0x2a5, 4, *LOOKUP)]),
]
SLOTS = {0x64e9638: 0x3c154d0, 0x64e9640: 0x3c15810, 0x64e4ea8: 0x4524e40, 0x646e990: 0x43df4b}


def build():
    with tempfile.TemporaryDirectory() as out:
        subprocess.run([*FLAGS, '--out-dir', out, 'probe.rs'], check=True, cwd=HERE)
        return [f.read_bytes() for f in sorted(Path(out).glob('*.o'))]


def extract(obj, read, function):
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
    (symbol, _, idx, value, size), = [s for s in syms if s[1] == 2 and function['label'] in s[0]]
    section = '.text.' + symbol
    body = by[section]
    require(secs[idx]['name'] == section and value == 0
            and size == len(body) == function['end'] - function['start'], 'source extent')
    rels = []
    rows = struct.iter_unpack('<QQq', by['.rela' + section])
    for (off, info, addend), (pos, kind, va, label, width) in zip(rows, function['bindings'], strict=True):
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
                require(s['offset'] >= 0 and s['size'] >= 0 and s['offset'] + s['size'] <= len(obj), 'ring section extent')
                found.append((s['name'][6:], obj[s['offset']:s['offset']+s['size']]))
    (symbol, body), = found
    return symbol, body


def validate(body, target, rels, function):
    result = compare(body, target, rels)
    require(result['relocation_qualified'], 'non-relocation difference')
    for off, _, va, _, _ in function['bindings']:
        require(function['start'] + off + 4 + struct.unpack_from('<i', target, off)[0] == va, 'linked destination')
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
    rows = [r for r in struct.iter_unpack('<QQq', read(rela['address'], rela['size'])) if r[0] in SLOTS]
    require(sorted(rows) == sorted((a, 8, v) for a, v in SLOTS.items()), 'relative slots')
    require(read(0x43df4b, 23) == b'l1/src/qtys/impl_ntl.rs'
            and struct.unpack('<QII', read(0x646e998, 16)) == (23, 682, 1), 'diagnostic Location')
    objects = build()
    require(objects == build(), 'inconsistent ET_REL objects')
    out, files = [], {}
    print('RE-004 #115', SHA)
    for f in FUNCTIONS:
        start, end = f['start'], f['end']
        frame, = [x for x in frames if x['start'] == start]
        require(frame['end'] == end and frame['section'] == '.text' and frame['lsda'] is None, 'target extent')
        for site, owner in f['callers'].items():
            raw = read(site, 6)
            require(raw[:2] == b'\xff\x15' and site + 6 + struct.unpack_from('<i', raw, 2)[0] == f['slot'], 'caller')
            require([x['start'] for x in frames if x['start'] <= site < x['end']] == [owner], 'caller extent')
        target = read(start, end - start)
        obj, = [b for b in objects if any(s['name'].startswith('.text.') and f['label'] in s['name'] for s in sections(b))]
        body, symbol, rels = extract(obj, read, f)
        result = validate(body, target, rels, f)
        for i in range(len(target)):
            changed = bytearray(target)
            changed[i] ^= 1
            try:
                validate(body, changed, rels, f)
            except ValueError:
                continue
            raise ValueError(f'surviving mutation at {i:#x}')
        out.append(dict(start=start, end=end, fde=frame['fde'], slot=hex(f['slot']),
                        callers={hex(k): hex(v) for k, v in f['callers'].items()},
                        target_body_sha256=digest(target), source_body_sha256=digest(body), target_hex=target.hex(),
                        symbol=symbol, relocations=rels, comparison=result, rejected_bit_flips=len(target)))
        files[f'{start:x}.hex'] = body.hex() + '\n'
        print(f'{start:#x}..{end:#x}', {k: v for k, v in result.items() if not k.endswith('offsets')})
    ring_symbol, ring = ring_body(objects)
    frame, = [x for x in frames if x['start'] == RING]
    require(frame['end'] == RING_END and ring == read(RING, RING_END - RING), 'ring iterator body')
    files['ring.hex'] = ring.hex() + '\n'
    record = dict(target_sha256=SHA, flags=FLAGS[2:], relative_slots={hex(k): hex(v) for k, v in SLOTS.items()},
                  sources={s: digest((ROOT / s).read_bytes()) for s in SOURCES}, functions=out,
                  ring=dict(start=RING, end=RING_END, fde=frame['fde'], symbol=ring_symbol,
                            body_sha256=digest(ring), raw_equal=True))
    files['records.json'] = json.dumps(record, indent=2) + '\n'
    for name, text in files.items():
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name + ' drift')
    print('Two identical builds, every constant equal, every single-byte mutation rejected')
    print('Ring iterator 0x4561f70..0x4561fd6 raw equal, no relocations')


if __name__ == '__main__':
    main()
