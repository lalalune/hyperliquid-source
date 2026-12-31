"""Static #115 SpotSend selector. Compare unmodified linked Rust code."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-node115-dispatch-low-vault-scope/verify.py'
spec = importlib.util.spec_from_file_location('vault_scope_115', BASE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
check, read, sha = v.check, v.read, v.sha
START, SIZE = 0x59d9bb0, 246
# Offset, ELF kind, Rust symbol, target operand destination, resolved callee,
# target FDE size and independent call site in the central arm 29 wrapper.
FIELDS = [
    (80, 9, r'_ZN6lookup11token_index17h[0-9a-f]{16}E', 0x64e50f8, 0x46dbba0, 1292, 0x2c09c78),
    (128, 4, r'_ZN120_.*btree\.\.set\.\.BTreeSet.*FromIterator.*9from_iter17h[0-9a-f]{16}E',
     0x451e890, 0x451e890, 287, 0x2c09cbf),
    (158, 9, '_rjem_malloc', 0x64df480, 0x6355830, 194, 0x2c09d8a),
    (181, 9, 'memcpy', 0x64df508, None, 0, 0x2c09da5),
    (242, 9, r'_RNvNtCs\w+_5alloc7raw_vec12handle_error', 0x64df498, 0x141e264, 21, 0x2c09fc9),
]


def resolve(elf, kind, slot, name):
    if kind == 4:
        return slot
    if name != 'memcpy':
        return v.got(elf, slot)
    dyn = elf.get_section_by_name('.rela.dyn')
    rel, = [r for r in dyn.iter_relocations() if r['r_offset'] == slot]
    sym = elf.get_section(dyn['sh_link']).get_symbol(rel['r_info_sym'])
    check(rel['r_info_type'] == 6 and rel['r_addend'] == 0 and
          sym.name == name and sym['st_shndx'] == 'SHN_UNDEF', 'memcpy GLOB_DAT')
    return None


def validate(body, base, fields, side):
    check(len(body) == SIZE, 'wrong extent')
    for field, (off, kind, pattern, slot, *_) in zip(fields, FIELDS, strict=True):
        check((field['offset'], field['width'], field['kind'], field['addend']) ==
              (off, 4, kind, -4) and re.fullmatch(pattern, field['symbol']), 'wrong field')
        check(field['target_destination'] == slot and
              v.dest(body, base, off, kind) == field[side + '_destination'], 'wrong destination')


def extract(elf):
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    fn, = [s for s in symbols.iter_symbols() if s.name.startswith('_ZN9spot_keys9spot_keys17h')]
    base = fn['st_value']
    check(fn['st_size'] == SIZE and fn['st_info']['type'] == 'STT_FUNC', 'compiler extent')
    body = read(elf, base, SIZE)
    rows = sorted((r['r_offset'] - base, r) for r in table.iter_relocations()
                  if base <= r['r_offset'] < base + SIZE)
    fields = []
    for (offset, row), (off, kind, pattern, slot, *_) in zip(rows, FIELDS, strict=True):
        sym = symbols.get_symbol(row['r_info_sym'])
        check((offset, row['r_info_type'], row['r_addend']) == (off, kind, -4), 'ELF field')
        check(re.fullmatch(pattern, sym.name), 'wrong callee')
        address = v.dest(body, base, off, kind)
        linked = resolve(elf, kind, address, sym.name)
        field = dict(offset=off, kind=kind, width=4, addend=-4, symbol=sym.name,
                     compiled_destination=address, target_destination=slot, compiled_callee=linked)
        if linked is not None:
            check(linked == sym['st_value'] and sym['st_info']['type'] == 'STT_FUNC'
                  and sym['st_size'] > 0, 'linked symbol')
            field['compiled_size'] = sym['st_size']
            field['compiled_sha256'] = sha(read(elf, linked, sym['st_size']))
        else:
            check(sym['st_shndx'] == 'SHN_UNDEF', 'import')
        fields.append(field)
    return dict(compiled_start=base, source_body_sha256=sha(body), relocations=fields), body


def build():
    work = v.ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/target', CARGO_BUILD_JOBS='4')
        subprocess.run(v.BUILD, cwd=HERE, env=env, check=True)
        binary = Path(tmp + '/target/release/spot_keys')
        with binary.open('rb') as handle:
            record, body = extract(ELFFile(handle))
        record['elf_sha256'] = sha(binary.read_bytes())
        return record, body


def replay(elf, fdes, record, source):
    check(fdes[START] == START + SIZE and fdes[0x4e0fd10] == 0x4e10079 and
          fdes[0x2c09980] == 0x2c09fed, 'FDE bounds')
    table = 0x915b34
    check(read(elf, 0x4e0fd2c, 7) == b'\x48\x8d\x0d' + struct.pack('<i', table-0x4e0fd33),
          'table reference')
    arm = table + struct.unpack('<i', read(elf, table + 29*4, 4))[0]
    check(arm == 0x4e0fed7 and read(elf, arm, 7) == bytes.fromhex('4883c6084889fb')
          and v.dest(read(elf, arm+7, 5), arm+7, 1, 4) == START, 'SpotSend call')
    target = read(elf, START, SIZE)
    fields = record['relocations']
    check(sha(source) == record['source_body_sha256'], 'source hash')
    validate(source, record['compiled_start'], fields, 'compiled')
    validate(target, START, fields, 'target')
    for field, (_, kind, _, slot, address, length, site) in zip(fields, FIELDS, strict=True):
        width = 5 if kind == 4 else 6
        check(v.dest(read(elf, site, width), site, width-4, kind) == slot, 'central binding')
        check(resolve(elf, kind, slot, field['symbol']) == address, 'node callee')
        field.update(central_call=site, target_callee=address)
        if address is not None:
            check(fdes[address] == address + length, 'node callee extent')
            field.update(target_size=length, target_sha256=sha(read(elf, address, length)))
    metrics = v.compare(source, target, fields)
    check(metrics['relocation_qualified'], 'non-relocation difference')
    record.update(metrics, start=START, end=START+SIZE, target_body_sha256=sha(target),
                  target_hex=target.hex(), arm=arm, caller=arm+7)
    return target


def controls(record, source, target):
    count = 0
    fields = record['relocations']
    for side, base, body in [('compiled', record['compiled_start'], source), ('target', START, target)]:
        for field in fields:
            bad = bytearray(body)
            bad[field['offset']] ^= 1
            try:
                validate(bad, base, fields, side)
            except ValueError as err:
                check(str(err) == 'wrong destination', 'control failed for unrelated reason')
                count += 1
            else:
                raise ValueError('redirected call accepted')
    bad = bytearray(source)
    bad[19] ^= 1
    check(not v.compare(bad, target, fields)['relocation_qualified'], 'length mutation accepted')
    # The central/timed offset is a different state layout, not a relocation.
    stale = bytearray(source)
    check(stale[42:46] == bytes.fromhex('1c4e0000'), 'recording flag displacement')
    stale[42:46] = bytes.fromhex('ac420000')
    check(not v.compare(stale, target, fields)['relocation_qualified'], 'stale layout accepted')
    for side, base, body in [('compiled', record['compiled_start'], source), ('target', START, target)]:
        for i in range(SIZE):
            bad = bytearray(body)
            bad[i] ^= 1
            try:
                validate(bad, base, fields, side)
                check(v.compare(bad, target if side == 'compiled' else source, fields)['relocation_qualified'],
                      'unmasked mutation')
            except ValueError:
                count += 1
            else:
                raise ValueError(f'accepted {side} byte mutation {i}')
    return count + 2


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
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    check(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler version')
    record.update(compiler=version, identical_builds=2)
    blob = v.NODE.read_bytes()
    check(sha(blob) == v.SHA, 'node digest')
    fdes = {r['start']: r['end'] for r in v.eh_frame_records(blob)[1]}
    with v.NODE.open('rb') as handle:
        target = replay(ELFFile(handle), fdes, record, source)
    record.update(target_sha256=v.SHA, inputs={n: sha((HERE/n).read_bytes())
                  for n in ('Cargo.toml', 'Cargo.lock', 'main.rs', '../RE-010-node115-dispatch-low-spot-keys/lookup/lib.rs', '../RE-010-node115-dispatch-low-spot-keys/lookup/Cargo.toml', '../RE-010-node115-dispatch-low-vault-scope/verify.py')}, build=v.BUILD)
    print(HERE.name, v.SHA)
    print('raw equal', record['raw_equal_bytes'], '/', SIZE, 'non-relocation equal',
          record['equal_non_relocation_bytes'], '/', record['non_relocation_bytes'])
    record['rejected_mutations'] = controls(record, source, target)
    print('Rejected mutations:', record['rejected_mutations'])
    text = json.dumps(record, indent=2, sort_keys=True) + '\n'
    if args.write:
        path.write_text(text)
        body_path.write_text(source.hex() + '\n')
    check(text == path.read_text() and source.hex() + '\n' == body_path.read_text(), 'packet drift')


if __name__ == '__main__':
    main()
