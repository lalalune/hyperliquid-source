"""RE-011 #3922. Compare the unlinked request IP lookup, constant pool and LSDA."""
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
START, END = 0x2a06530, 0x2a06707
GOT = {0x64df4c0: ('panic_in_cleanup', 0x1680cab), 0x64df508: ('memcpy', None)}
DIRECT = {0x232ae70: 'snapshot', 0x29e4c10: 'drop_in_place$LT$ip..Store', 0x63f0a50: '_Unwind_Resume'}
DATA = {0x4557f0: 16}
CALLS = [0x2a201c9, 0x2a233bb, 0x2a2395a, 0x2a248d9, 0x2a26800, 0x2a26daa,
         0x2a28360, 0x2a2892e, 0x2a28ce0, 0x2a2935d, 0x2a297c6, 0x2a29d88, 0x2a2cbef]


def _strict_object_pairs_216_2234(pairs):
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
    from elftools.elf.elffile import ELFFile
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked', '-q',
                    '--', '-Csave-temps'], cwd=harness, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    matches = []
    for path in (target / 'release/deps').glob('ip-*.ip*.rcgu.o'):
        with path.open('rb') as f:
            elf = ELFFile(f)
            for s in elf.iter_sections():
                if s.name.startswith('.text._ZN2ip7context17'):
                    matches.append(extract(elf, s))
    [result] = matches
    return result


def extract(elf, text):
    rela = elf.get_section_by_name('.rela' + text.name)
    symbols = elf.get_section(rela['sh_link'])
    fields, names, constants = [], [], {}
    for r in rela.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        fields.append(dict(offset=r['r_offset'], type=r['r_info_type'], width=4, addend=r['r_addend']))
        names.append(sym.name or elf.get_section(sym['st_shndx']).name)
        if r['r_info_type'] == 2:
            section = elf.get_section(sym['st_shndx'])
            width = section['sh_entsize']
            check(section.name == f'.rodata.cst{width}' and width in (8, 16), 'constant section')
            pos = sym['st_value']
            constants[sym.name] = section.data()[pos:pos+width].hex()
    table = elf.get_section_by_name('.gcc_except_table' + text.name[5:])
    check(not elf.get_section_by_name('.rela' + table.name), 'LSDA relocation')
    return text.data(), fields, names, constants, table.data().hex()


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
    code, fields, names, constants, lsda = source
    check(fde['end'] == END and len(code) == END-START, 'FDE extent')
    check(fde['lsda'] == 0x24e7d8 and raw(fde['lsda'], 40).hex() == lsda, 'LSDA')
    rd = next(s for s in secs if s['name'] == '.rela.dyn')
    dyn = {a: (t, b) for a, t, b in struct.iter_unpack('<QQq', raw(rd['address'], rd['size'])) if a in GOT}
    check(dyn[0x64df4c0] == (8, 0x1680cab) and dyn[0x64df508] == ((7 << 32) + 6, 0), 'GOT bindings')
    for addr in CALLS:
        call = raw(addr, 5)
        check(call[0] == 0xe8 and addr + 5 + struct.unpack_from('<i', call, 1)[0] == START, 'caller')
    body = raw(START, len(code))
    stats = compare(code, body, fields)
    check(stats['relocation_qualified'], 'difference outside relocations')
    check(not compare(code, body, fields[1:])['relocation_qualified'], 'missing field control')
    check(not compare(bytes([code[0] ^ 1])+code[1:], body, fields)['relocation_qualified'], 'opcode control')
    forward, reverse, mapping = {}, {}, []
    for field, sym in zip(fields, names, strict=True):
        off = field['offset']
        dest = START + off + 4 + struct.unpack_from('<i', body, off)[0]
        check(sym and field['width'] == 4 and field['addend'] == -4 and code[off:off+4] == bytes(4),
              'invalid relocation')
        check(forward.setdefault(sym, dest) == dest and reverse.setdefault(dest, sym) == sym, 'bijection')
        if dest in DATA:
            check(field['type'] == 2 and raw(dest, DATA[dest]).hex() == constants.get(sym), 'constant')
        elif dest in GOT:
            check(field['type'] == 9 and GOT[dest][0] in sym, 'GOT symbol')
        else:
            check(field['type'] == 4 and dest in DIRECT and DIRECT[dest] in sym, 'direct symbol')
        mapping.append(dict(offset=off, symbol=sym, destination=hex(dest),
                            resolved='memcpy' if dest == 0x64df508 else hex(dyn[dest][1] if dest in GOT else dest)))
    check(len(mapping) == 7 and set(reverse) == set(DATA) | set(GOT) | set(DIRECT), 'destination set')
    check(set(constants) == {reverse[k] for k in DATA}, 'constant set')
    print(f'{START:#x}..{END:#x} {len(code)} B, {stats["raw_equal_bytes"]} raw equal, '
          f'{len(mapping)} relocation fields, {len(reverse)} bindings, 0 non-relocation diffs')
    print('Verified 13 callers, SIMD constant, two GOT references and 40 LSDA bytes')
    return dict(packet=HERE.name, component='evm-rpc', target='node115', target_sha256=SHA,
                fde=fde, callers=CALLS, size=len(code), source_body_sha256=digest(code),
                target_body_sha256=digest(body), raw_equal_bytes=stats['raw_equal_bytes'],
                raw_difference_offsets=stats['raw_difference_offsets'], relocation_qualified=True,
                relocations=fields, relocation_map=mapping, constants=constants, lsda=lsda)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    r = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    body = (HERE / 'bodies.bin').read_bytes()
    if args.rebuild:
        with tempfile.TemporaryDirectory() as td:
            source = build(HERE / 'harness', Path(td))
    else:
        source = body, r['relocations'], [m['symbol'] for m in r['relocation_map']], r['constants'], r['lsda']
    check(source[0] == body and validate(source) == r, 'committed evidence differs')
    print('PASS', 'offline rebuild' if args.rebuild else 'committed evidence', SHA)


if __name__ == '__main__':
    main()
