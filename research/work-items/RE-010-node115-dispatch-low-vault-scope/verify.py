"""Static #115 CreateVault scope comparison. No target execution or placement."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
from byte_progress import compare

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, SIZE = 0x283b520, 129
TWINS = (0x283c0b0, 0x283c800)
# Field offset, ELF kind, symbol pattern, target destination, function size.
FIELDS = [
    (61, 4, r'_ZN5alloc11collections5btree3map5entry28VacantEntry.*12insert_entry17h[0-9a-f]{16}E', 0x26d59a0, 236),
    (111, 4, r'_ZN99_.*btree..map..BTreeMap.*Drop.*4drop17h[0-9a-f]{16}E', 0x24722c0, 730),
    (119, 4, '_Unwind_Resume', 0x63f0a50, 0),
    (125, 9, r'_RNvNtCs\w+_4core9panicking16panic_in_cleanup', 0x64df4c0, 20),
]
BUILD = ['cargo', '+1.95.0', 'rustc', '--release', '--offline', '--locked',
         '--', '-Clink-arg=-Wl,--emit-relocs']


def check(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(elf, va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    return elf.stream.read(size)


def dest(body, base, off, kind):
    opcode = {4: b'\xe8', 9: b'\xff\x15'}[kind]
    check(body[off-len(opcode):off] == opcode, 'wrong call opcode')
    return base + off + 4 + struct.unpack_from('<i', body, off)[0]


def check_plt(elf, address):
    stub = read(elf, address, 6)
    check(stub[:2] == b'\xff\x25', 'PLT jump')
    slot = address + 6 + struct.unpack_from('<i', stub, 2)[0]
    table = elf.get_section_by_name('.rela.plt')
    row, = [r for r in table.iter_relocations() if r['r_offset'] == slot]
    name = elf.get_section(table['sh_link']).get_symbol(row['r_info_sym']).name
    check(row['r_info_type'] == 7 and name == '_Unwind_Resume', 'wrong JUMP_SLOT')
    return slot


def got(elf, slot):
    row, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
            if r['r_offset'] == slot]
    check(row['r_info_type'] == 8 and row['r_info_sym'] == 0, 'expected RELATIVE')
    return row['r_addend']


def extract(elf):
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    fn, = [s for s in symbols.iter_symbols() if '18create_vault_scope17h' in s.name]
    base = fn['st_value']
    check(fn['st_size'] == SIZE and fn['st_info']['type'] == 'STT_FUNC', 'compiler extent')
    body = read(elf, base, SIZE)
    rows = sorted((r['r_offset'] - base, r) for r in table.iter_relocations()
                  if base <= r['r_offset'] < base + SIZE)
    fields = []
    for (offset, row), (off, kind, pattern, expected, length) in zip(rows, FIELDS, strict=True):
        sym = symbols.get_symbol(row['r_info_sym'])
        check((offset, row['r_info_type'], row['r_addend']) == (off, kind, -4), 'ELF field')
        check(re.fullmatch(pattern, sym.name) and sym['st_size'] == length, 'wrong callee')
        address = dest(body, base, off, kind)
        field = dict(offset=off, kind=kind, width=4, addend=-4, symbol=sym.name,
                     compiled_destination=address, target_destination=expected)
        if length == 0:
            field['compiled_jump_slot'] = check_plt(elf, address)
        else:
            if kind == 9:
                address = field['compiled_relative'] = got(elf, address)
            check(address == sym['st_value'], 'linked call destination')
            field['compiled_callee_sha256'] = sha(read(elf, address, length))
        fields.append(field)
    return dict(compiled_start=base, source_body_sha256=sha(body), relocations=fields), body


def build():
    work = ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/target')
        subprocess.run(BUILD, cwd=HERE, env=env, check=True, stdout=sys.stderr)
        with open(tmp + '/target/release/scope', 'rb') as handle:
            return extract(ELFFile(handle))


def verify_body(body, base, fields, side):
    check(len(body) == SIZE, 'wrong extent')
    for field, (off, kind, pattern, expected, _) in zip(fields, FIELDS, strict=True):
        check((field['offset'], field['width'], field['kind'], field['addend']) ==
              (off, 4, kind, -4) and re.fullmatch(pattern, field['symbol']), 'wrong field')
        address = dest(body, base, off, kind)
        check(field['target_destination'] == expected and
              address == field[side + '_destination'], 'wrong destination')


def verify_target(elf, fdes, record, source):
    fields = record['relocations']
    verify_body(source, record['compiled_start'], fields, 'compiled')
    check(sha(source) == record['source_body_sha256'], 'source hash')
    check(fdes[0x2bdb920] == 0x2bdba96, 'dispatcher extent')
    table = 0x60a1f0
    lea = read(elf, 0x2bdb934, 7)
    check(lea[:3] == b'\x48\x8d\x0d' and
          0x2bdb93b + struct.unpack_from('<i', lea, 3)[0] == table, 'table base')
    arm = table + struct.unpack('<i', read(elf, table + 7 * 4, 4))[0]
    check(arm == 0x2bdba28 and dest(read(elf, arm + 7, 5), arm + 7, 1, 4) == START, 'arm 7')
    for _, _, _, address, length in FIELDS:
        if length:
            if address == 0x64df4c0:
                address = record['target_relative'] = got(elf, address)
                check(address == 0x1680cab, 'cleanup destination')
            check(fdes[address] == address + length, 'target helper extent')
        else:
            record['target_jump_slot'] = check_plt(elf, address)
    for start in (*TWINS, START):
        check(fdes[start] == start + SIZE, 'target extent')
        target = read(elf, start, SIZE)
        verify_body(target, start, fields, 'target')
        metrics = compare(source, target, fields)
        check(metrics['relocation_qualified'], 'non-relocation difference')
    record.update(metrics, start=START, end=START+SIZE, target_body_sha256=sha(target),
                  target_hex=target.hex(), arm=arm, caller=arm+7, twins=TWINS)
    return target


def controls(record, source, target):
    count = 0
    fields = record['relocations']
    for side, base, body in [('compiled', record['compiled_start'], source), ('target', START, target)]:
        for field in fields:
            bad = bytearray(body)
            bad[field['offset']] ^= 1
            try:
                verify_body(bad, base, fields, side)
            except ValueError as err:
                check(str(err) == 'wrong destination', 'control failed for unrelated reason')
                count += 1
            else:
                raise ValueError('redirected call accepted')
    bad = bytearray(source)
    bad[93] ^= 1
    check(not compare(bad, target, fields)['relocation_qualified'], 'tag mutation accepted')
    return count + 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    path = HERE / 'records.json'
    body_path = HERE / 'rebuilt.hex'
    if args.rebuild or args.write:
        record, source = build()
        check((record, source) == build(), 'two builds differ')
        print('Two fresh offline builds agree on the function, fields and callee hashes.')
    else:
        record = json.loads(path.read_text())
        source = bytes.fromhex(body_path.read_text())
    blob = NODE.read_bytes()
    check(sha(blob) == SHA, 'node digest')
    fdes = {r['start']: r['end'] for r in eh_frame_records(blob)[1]}
    with NODE.open('rb') as handle:
        target = verify_target(ELFFile(handle), fdes, record, source)
    record.update(target_sha256=SHA, inputs={n: sha((HERE/n).read_bytes())
                  for n in ('Cargo.toml', 'Cargo.lock', 'main.rs')}, build=BUILD)
    print(HERE.name, SHA)
    print('raw equal', record['raw_equal_bytes'], '/', SIZE, 'non-relocation equal',
          record['equal_non_relocation_bytes'], '/', record['non_relocation_bytes'])
    print('Rejected mutations:', controls(record, source, target))
    text = json.dumps(record, indent=2) + '\n'
    if args.write:
        path.write_text(text)
        body_path.write_text(source.hex() + '\n')
    check(text == path.read_text() and source.hex() + '\n' == body_path.read_text(), 'packet drift')


if __name__ == '__main__':
    main()
