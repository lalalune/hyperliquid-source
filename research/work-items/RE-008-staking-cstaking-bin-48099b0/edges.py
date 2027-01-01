"""Follow the CStaking read_seq object references into both error bodies."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from census import HERE, START, END, SITES, check, sha, old, split, check_data

MANIFEST = Path('research/work-items/RE-004-node115-fee-day-parent-owned-rmp/harness/Cargo.toml')
ALLOCATOR = b"""extern crate tikv_jemallocator;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
"""
# Following RE-004-fees-volume-pairs, take the address of the method.
LENGTH = b"""
#[unsafe(no_mangle)]
pub static SIZE_ERROR: fn(usize, &dyn serde::de::Expected) -> Error =
    <Error as serde::de::Error>::invalid_length;
"""


def sources():
    probe, failure = split((HERE/'probe.rs').read_bytes())
    probe = probe.replace(b'use std::fmt;', ALLOCATOR)
    probe = probe[:probe.index(b'#[unsafe(no_mangle)]\npub fn wrong_length')] + probe[probe.index(b'#[cfg(test)]'):]
    failure = failure[:failure.index(b'    #[inline]')] + failure[failure.index(b'    #[inline(never)]'):]
    return probe + LENGTH, failure


def build(path, deps):
    jem, = deps.glob('libtikv_jemallocator-*.rlib')
    probe, failure = sources()
    return old.build(path, deps, probe, failure=failure, extra=['--extern', 'tikv_jemallocator='+str(jem)])


def compare(path, deps, binary, elf, frames):
    name, raw, fields, _ = build(path, deps)
    by_offset = {off: sym for off, _, _, sym in fields}
    parent = json.loads((HERE/'census.json').read_bytes())['records'][0]

    def read(va, length):
        off, = elf.address_offsets(va)
        return binary[off:off+length]

    target = read(START, END-START)
    check(raw.hex() == parent['raw'] and old.place(raw, fields, target, SITES) == target, 'same visitor')
    data = check_data(path, name, binary, elf)
    check(data['placed'] == json.loads((HERE/'census.json').read_bytes())['data_edges']['placed'],
          'EpochTracker method')
    objects = [ELFFile(io.BytesIO(f.read_bytes())) for f in path.glob('lib.probe.*rcgu.o')]
    symbols = {}
    for obj in objects:
        table = obj.get_section_by_name('.symtab')
        for sym in table.iter_symbols():
            if sym['st_info'].type == 'STT_FUNC' and sym['st_size']:
                symbols.setdefault(sym.name, []).append((obj, table, sym))

    def body(va, symbol, expected):
        (obj, table, sym), = symbols[symbol]
        sec = obj.get_section(sym['st_shndx'])
        frame = frames[va]
        code = sec.data()
        check(sym['st_value'] == 0 and len(code) == sym['st_size'] == frame['end']-va, 'extent')
        linked = bytearray(code)
        rels = obj.get_section_by_name('.rela'+sec.name)
        rows = []
        for r, (offset, kind, dest, fragment) in zip(rels.iter_relocations() if rels else [], expected, strict=True):
            ref = table.get_symbol(r['r_info_sym'])
            check((r['r_offset'], r['r_info_type'], r['r_addend']) == (offset, kind, -4), 'field')
            check(code[offset:offset+4] == bytes(4) and fragment in ref.name, 'symbol or addend')
            if dest == 0x44a7ff:
                start = ref['st_value']
                data = obj.get_section(ref['st_shndx']).data()[start:start+31]
                check(data == read(dest, 31) == b'\x0finvalid length \xc0\x0b, expected \xc0\0', 'format')
            if dest in (0x4892290, 0x57a6f70):
                check(ref.name == fragment, 'shared symbol')
            struct.pack_into('<i', linked, offset, dest-(va+offset)-4)
            rows.append([offset, kind, -4, ref.name, dest])
        target = read(va, len(code))
        check(linked == target and linked != read(va+1, len(code)), 'placement '+hex(va))
        for offset, *_ in rows:
            bad = linked.copy()
            bad[offset] ^= 1
            check(bad != target, 'redirect')
        cie, fde, lsda = old.util.unwind(obj, sym, table)
        tc, tf = [old.util.record(binary, next(elf.address_offsets(frame[k]))) for k in ('cie', 'fde')]
        check(cie == tc and not lsda and frame['lsda'] is None, 'CIE/LSDA')
        check(fde[12:].rstrip(bytes(1)) == tf[12:].rstrip(bytes(1)), 'CFI')
        return dict(frame=frame, symbol=symbol, raw=code.hex(), placed=linked.hex(), fields=rows,
                    cie=cie.hex(), fde=fde.hex(), target_fde=tf.hex(),
                    raw_equal=sum(x == y for x, y in zip(code, target, strict=True)))

    display, custom = by_offset[152], by_offset[174]
    records = [
        body(0x47d2d20, by_offset[46], [(36, 9, 0x64df6c8, 'Display'), (58, 2, 0x57a6f70, display),
                                      (70, 2, 0x44a7ff, 'anon.'), (80, 4, 0x4892290, custom)]),
        body(0x4892290, custom, [(31, 9, 0x64df6e8, 'format_inner'), (50, 9, 0x64df480, '_rjem_malloc'),
                               (73, 9, 0x64df508, 'memcpy'), (150, 9, 0x64df498, 'handle_error')]),
        body(0x57a6f70, display, []),
    ]
    other, = [k for k in symbols if 'rmp_serde..decode..Error' in k and '6custom' in k]
    (obj, _, sym), = symbols[other]
    rejected = obj.get_section(sym['st_shndx']).data()
    check(len(rejected) == 157 and custom != other, 'alternate custom')
    return dict(visitor=name, fields=fields, helpers=records, other=other, rejected=rejected.hex())


def main():
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == old.NODE, 'node')
    elf = ELFFile(io.BytesIO(binary))
    frames = {r['start']: r for r in old.util.eh_frame_records(binary)[1]}
    slots = {0x64df6c8: 0x1689420, 0x64df6e8: 0x141e3a0, 0x64df480: 0x6355830, 0x64df498: 0x141e264}
    dyn = {a: (k, v) for a, k, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
           if a in slots or a == 0x64df508}
    for slot, va in slots.items():
        check(dyn[slot] == (8, va), 'relative slot')
    info, add = dyn[0x64df508]
    check(info & 0xffffffff == 6 and add == 0 and
          elf.get_section_by_name('.dynsym').get_symbol(info >> 32).name == 'memcpy', 'memcpy slot')
    with tempfile.TemporaryDirectory(dir='work') as d:
        root = Path(d).resolve()
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-j4',
                        '--manifest-path', MANIFEST, '--target-dir', root/'deps',
                        '-p', 'serde', '-p', 'rmp-serde', '-p', 'tikv-jemallocator'], check=True)
        deps = root/'deps/release/deps'
        result = compare(root/'a', deps, binary, elf, frames)
        check(result == compare(root/'b', deps, binary, elf, frames), 'repeat')
    result.update(node=old.NODE, slots=slots, lock=sha(MANIFEST.with_name('Cargo.lock').read_bytes()),
                  sources=[sha(t) for t in sources()])
    output = HERE/'edges.json'
    encoded = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        output.write_bytes(encoded)
    check(output.read_bytes() == encoded, 'saved evidence')
    for r in result['helpers']:
        print(hex(r['frame']['start']), 'raw', r['raw_equal'], 'placed', len(bytes.fromhex(r['placed'])))
    print('PASS', old.NODE, 'same visitor, two builds, CFI, alternate 157-byte custom rejected')


if __name__ == '__main__':
    main()
