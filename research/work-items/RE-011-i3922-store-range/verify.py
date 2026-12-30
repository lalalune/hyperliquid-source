"""RE-011 #3922. Rebuild the inclusive archive range poll and compare unlinked ELF sections."""
import argparse
import hashlib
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
from byte_progress import compare
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2a0acc0, 0x2a0b327
TABLE = 0x601254
CALLS = [0x2a20457, 0x2a2dc3c]
OPTIONS = '-Cllvm-args=-tail-dup-size=3 -tail-merge-size=2'
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
       0x64df4c0: 0x1680cab, 0x64e1360: 0x1681e80, 0x64e1368: 0x1681e60,
       0x64df6e8: 0x141e3a0}
BINDINGS = {
    TABLE: '.rodata.', 0x64df480: '_rjem_malloc', 0x64df508: 'memcpy',
    0x6445158: '.data.rel.ro.', 0x24a7c50: 'Display$GT$3fmt', 0x449dde: '.Lanon.',
    0x64df6e8: 'format_inner', 0x6443d58: '.data.rel.ro.', 0x2b3daa0: 'spawn_blocking',
    0x2e4a980: 'Future$GT$4poll', 0x29b0880: 'join_error', 0x64df4a0: '_rjem_sdallocx',
    0x29e7380: 'Reader..range_query_inclusive', 0x230e6e0: 'Row$u20$as$u20$core..ops..drop',
    0x6444f08: '.data.rel.ro.', 0x6445168: '.data.rel.ro.', 0x6443d70: '.data.rel.ro.',
    0x64e1360: 'resumed_panic', 0x64e1368: '28panic_const_async_fn_resumed',
    0x64df498: 'handle_error', 0x63f0a50: '_Unwind_Resume', 0x29f5570: 'reader..Reader$GT$',
    0x29ec150: 'lu..background', 0x64df4c0: 'panic_in_cleanup',
}
LOCATIONS = {
    0x6444f08: ['evm_rpc/src/evm_store.rs', 465, 39],
    0x6445168: ['db/src/block_reader.rs', 45, 114],
    0x6443d70: ['base/src/lu.rs', 111, 16],
    0x6443d58: ['base/src/lu.rs', 116, 5],
}
def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def build(harness, target, options=OPTIONS):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-p', 'mybin',
           '--', '-Csave-temps', '--remap-path-prefix=evm_rpc/src/../../base=base',
           '--remap-path-prefix=evm_rpc/src/../../db=db']
    if options:
        cmd.append(options)
    subprocess.run(cmd, cwd=harness, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    return extract(target)


def extract(target):
    from elftools.elf.elffile import ELFFile
    polls = []
    for path in (target / 'release/deps').glob('mybin-*.mybin*.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for section in elf.iter_sections():
                if section.name.startswith('.text._ZN5mybin8complete28_'):
                    polls.append(read_poll(elf, section))
    [poll] = polls
    return poll


def read_poll(elf, section):
    def references(sec):
        rela = elf.get_section_by_name('.rela' + sec.name)
        symbols = elf.get_section(rela['sh_link'])
        for r in rela.iter_relocations():
            sym = symbols.get_symbol(r['r_info_sym'])
            i = sym['st_shndx']
            ref = elf.get_section(i) if isinstance(i, int) else None
            yield r['r_offset'], r['r_info_type'], r['r_addend'], sym, ref

    fields, names, data = [], [], {}
    for off, kind, add, sym, ref in references(section):
        fields.append(dict(offset=off, type=kind, addend=add, width=4))
        name = sym.name or ref.name
        names.append(name)
        if kind != 2 or name in data:
            continue
        if name.startswith('.rodata.'):
            check(ref.name == '.rodata' + section.name[5:] and ref.data() == bytes(48), 'table')
            entries = []
            for loc, typ, val, target, dest in references(ref):
                check(loc == len(entries)*4 and typ == 2 and dest.name == section.name, 'PC32 jump')
                entries.append(target['st_value'] + val - loc % 16)
            data[name] = entries
        elif name.startswith('.data.rel.ro.'):
            [(loc, typ, val, target, dest)] = references(ref)
            check((loc, typ, sym['st_value']) == (0, 1, 0), 'pointer relocation')
            zero, length = struct.unpack_from('<QQ', ref.data())
            pos = target['st_value'] + val
            text = dest.data()[pos:pos+length]
            check(not zero and len(text) == length and len(ref.data()) in (16, 24), 'string record')
            data[name] = [text.decode(), *struct.unpack('<II' if len(ref.data()) == 24 else '',
                                                       ref.data()[16:])]
        elif name.startswith('.Lanon.'):
            pos = sym['st_value']
            data[name] = ref.data()[pos:pos+sym['st_size']].hex()
        else:
            check('Display$GT$3fmt' in name and ref is None, 'unexpected PC32')
    lsda = elf.get_section_by_name('.gcc_except_table' + section.name[5:])
    check(not elf.get_section_by_name('.rela' + lsda.name), 'LSDA relocation')
    return section.data(), fields, names, data, lsda.data().hex()


def destination(body, start, off):
    return start + off + 4 + struct.unpack_from('<i', body, off)[0]


def validate(source):
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(image) == SHA, 'target digest')
    secs = sections(image)

    def raw(va, length):
        s = next(s for s in secs if s['address'] and s['address'] <= va
                 and va + length <= s['address'] + s['size'])
        i = va - s['address'] + s['offset']
        return image[i:i+length]

    [fde] = [f for f in eh_frame_records(image, secs)[1] if f['start'] == START]
    code, fields, names, data, lsda = source
    check(fde['end'] == END and len(code) == END-START, 'extent')
    check(fde['lsda'] == 0x24eafc and lsda == raw(fde['lsda'], 124).hex(), 'LSDA')
    rd = next(s for s in secs if s['name'] == '.rela.dyn')
    dyn = {a: (t, b) for a, t, b in struct.iter_unpack('<QQq', raw(rd['address'], rd['size']))}
    check(all(dyn[k] == (8, v) for k, v in GOT.items()), 'GOT')
    check(dyn[0x64df508] == ((7 << 32) + 6, 0), 'memcpy')
    for at in CALLS:
        call = raw(at, 5)
        check(call[0] == 0xe8 and destination(call, at, 1) == START, 'caller')
    body = raw(START, len(code))
    stats = compare(code, body, fields)
    check(stats['relocation_qualified'], 'difference outside relocations')
    check(not compare(code, body, [])['relocation_qualified'], 'unmasked negative')
    forward, reverse, mapping = {}, {}, []
    for field, symbol in zip(fields, names, strict=True):
        off = field['offset']
        dest = destination(body, START, off)
        check(field['type'] in (2, 4, 9) and field['width'] == 4 and code[off:off+4] == bytes(4)
              and field['addend'] == {0xe5: 12, 0x121: 28}.get(off, -4), 'invalid field')
        base = dest - (field['addend'] + 4)
        check(forward.setdefault(symbol, base) == base and reverse.setdefault(base, symbol) == symbol,
              'not one-to-one')
        mapping.append(dict(offset=off, symbol=symbol, symbol_base=hex(base), target_destination=hex(dest)))
    check(len(fields) == 44 and reverse.keys() == BINDINGS.keys(), 'incomplete map')
    for base, key in BINDINGS.items():
        check(key in reverse[base], 'wrong binding ' + key)
    expected = [addr + d - START for addr in range(TABLE, TABLE+48, 16)
                for d in struct.unpack('<4i', raw(addr, 16))]
    check(data[reverse[TABLE]] == expected and all(0 <= d < len(code) for d in expected), 'jump tables')
    for base, record in {**LOCATIONS, 0x6445158: ['evm_archive_block']}.items():
        kind, ptr = dyn[base]
        size, = struct.unpack('<Q', raw(base+8, 8))
        actual = [raw(ptr, size).decode()]
        if base in LOCATIONS:
            actual.extend(struct.unpack('<II', raw(base+16, 8)))
        check(kind == 8 and data[reverse[base]] == record == actual, 'literal or Location')
    check(len(data) == 7 and data[reverse[0x449dde]] == raw(0x449dde, 38).hex(), 'format literal')
    print(f'{START:#x}..{END:#x} {len(code)} B, {stats["raw_equal_bytes"]} raw equal, '
          f'{len(fields)} fields, {len(forward)} bindings, 0 non-relocation diffs')
    print('Four Locations, two literals, 124 LSDA bytes and three tables verified', expected)
    return code, dict(packet=HERE.name, component='evm-rpc', target='node115', target_sha256=SHA,
                      fde=fde, calls=CALLS, size=len(code), source_body_sha256=digest(code),
                      target_body_sha256=digest(body), raw_equal_bytes=stats['raw_equal_bytes'],
                      raw_difference_offsets=stats['raw_difference_offsets'], relocation_qualified=True,
                      relocations=fields, relocation_map=mapping, referenced_data=data, lsda=lsda)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    records = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    blob = (HERE / 'bodies.bin').read_bytes()
    if args.rebuild:
        with tempfile.TemporaryDirectory() as td:
            source = build(HERE / 'harness', Path(td))
    else:
        source = (blob, records['relocations'], [m['symbol'] for m in records['relocation_map']],
                  records['referenced_data'], records['lsda'])
    check(validate(source) == (blob, records), 'committed object evidence differs')
    print('PASS', 'offline rebuild' if args.rebuild else 'committed evidence', SHA)


if __name__ == '__main__':
    main()
