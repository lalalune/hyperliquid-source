"""RE-011 #3922. Rebuild the timed permit acquisition poll and compare unlinked ELF sections."""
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
START, END = 0x2a04070, 0x2a0465c
TABLE = 0x601224
CALLS = [0x2a227a5, 0x2a2a2dd, 0x2a2d528]
GOT = {0x64e0f70: 0x15ed960, 0x64e0178: 0x5ce9840, 0x64e21f8: 0x5ce88c0,
       0x64df4c0: 0x1680cab, 0x64e1360: 0x1681e80, 0x64e1368: 0x1681e60}
BINDINGS = {
    TABLE: '.rodata.', 0x44f487: '.rodata..Lanon.', 0x6444e60: '.data.rel.ro.',
    0x29cc120: 'scoped', 0x6023ac: '.rodata..Lanon.', 0x5c842e0: 'Timespec3now',
    0x64e0f70: '7seconds', 0x6443d28: '.data.rel.ro.', 0x2b13e50: 'timeout7timeout',
    0x64df508: 'memcpy', 0x2b69af0: 'Future$GT$4poll', 0x29e4430: 'Timeout$LT$tokio',
    0x24a7c50: 'Display$GT$3fmt', 0x64e0178: 'Elapsed$u20$as', 0x4326d0: '.Lanon.',
    0x2a02770: 'diagnostic', 0x5c84210: 'sub_timespec', 0x6444e78: '.data.rel.ro.',
    0x6443d88: '.data.rel.ro.', 0x6443d40: '.data.rel.ro.',
    0x64e1360: 'resumed_panic', 0x64e1368: '28panic_const_async_fn_resumed',
    0x29e4b80: 'Result$LT$tokio..sync..semaphore..OwnedSemaphorePermit',
    0x63f0a50: '_Unwind_Resume', 0x29f5390: 'Semaphore..acquire_owned',
    0x29ea4e0: 'lu..timed', 0x29ead60: 'lu..timeout',
    0x64e21f8: '9drop_slow', 0x64df4c0: 'panic_in_cleanup',
}
FILE = 'evm_rpc/src/expensive_call_limiter.rs'
LOCATIONS = {
    0x6444e60: [FILE, 57, 50], 0x6444e78: [FILE, 56, 111],
    0x6443d28: ['base/src/lu.rs', 35, 15], 0x6443d40: ['base/src/lu.rs', 33, 16],
    0x6443d88: ['base/src/lu.rs', 24, 16],
}

def _strict_object_pairs_220_0034(pairs):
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


def build(harness, target):
    cmd = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '--bin', 'permit',
           '--', '-Csave-temps', '--remap-path-prefix=evm_rpc/src/../../base=base']
    subprocess.run(cmd, cwd=harness, check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    return extract(target)


def extract(target):
    from elftools.elf.elffile import ELFFile
    polls = []
    for path in (target / 'release/deps').glob('permit-*.permit*.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for section in elf.iter_sections():
                if section.name.startswith('.text._ZN6permit7acquire28_'):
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
        if name.startswith('.rodata..Lanon.'):
            check(sym['st_value'] == 0, 'interior literal')
            data[name] = ref.data().hex()
        elif name.startswith('.rodata.'):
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
            check(not zero and len(text) == length and len(ref.data()) == 24, 'string record')
            data[name] = [text.decode(), *struct.unpack('<II', ref.data()[16:])]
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
    check(fde['lsda'] == 0x24e62c and lsda == raw(fde['lsda'], 128).hex(), 'LSDA')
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
              and field['addend'] == {0x10f: 12, 0x3c4: 28}.get(off, -4), 'invalid field')
        base = dest - (field['addend'] + 4)
        check(forward.setdefault(symbol, base) == base and reverse.setdefault(base, symbol) == symbol,
              'not one-to-one')
        mapping.append(dict(offset=off, symbol=symbol, symbol_base=hex(base), target_destination=hex(dest)))
    check(len(fields) == 43 and reverse.keys() == BINDINGS.keys(), 'incomplete map')
    for base, key in BINDINGS.items():
        check(key in reverse[base], 'wrong binding ' + key)
    expected = [addr + d - START for addr in range(TABLE, TABLE+48, 16)
                for d in struct.unpack('<4i', raw(addr, 16))]
    check(data[reverse[TABLE]] == expected and all(0 <= d < len(code) for d in expected), 'jump tables')
    for base, record in LOCATIONS.items():
        kind, ptr = dyn[base]
        size, line, col = struct.unpack('<QII', raw(base+8, 16))
        actual = [raw(ptr, size).decode(), line, col]
        check(kind == 8 and data[reverse[base]] == record == actual, 'Location')
    check(len(data) == 9, 'missing data')
    for base, size in [(0x44f487, 37), (0x6023ac, 29), (0x4326d0, 19)]:
        check(data[reverse[base]] == raw(base, size).hex(), 'literal')
    print(f'{START:#x}..{END:#x} {len(code)} B, {stats["raw_equal_bytes"]} raw equal, '
          f'{len(fields)} fields, {len(forward)} bindings, 0 non-relocation diffs')
    print('Five Locations, three literals, 128 LSDA bytes and three tables verified', expected)
    return code, dict(packet=HERE.name, component='evm-rpc', target='node115', target_sha256=SHA,
                      fde=fde, calls=CALLS, size=len(code), source_body_sha256=digest(code),
                      target_body_sha256=digest(body), raw_equal_bytes=stats['raw_equal_bytes'],
                      raw_difference_offsets=stats['raw_difference_offsets'], relocation_qualified=True,
                      relocations=fields, relocation_map=mapping, referenced_data=data, lsda=lsda)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    records = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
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
