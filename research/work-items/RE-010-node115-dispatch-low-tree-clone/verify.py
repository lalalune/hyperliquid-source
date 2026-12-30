"""RE-010 #3924. Verify the two-set payload clone without rewriting operands."""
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
CENSUS = HERE.parent / 'RE-002-node115-collections-monomorph-census'
CORE = HERE.parent / 'RE-002-node115-sysroot-call-link/linked-comparison.json'
START, SIZE = 0x5133380, 228
MAP = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs'
CLONE = r'_ZN96_.*btree\.\.map\.\.BTreeMap.*5clone13clone_subtree17h[0-9a-f]{16}E(?:\.llvm\.\d+)?'
DROP = r'_ZN99_.*btree\.\.map\.\.BTreeMap.*Drop.*4drop17h[0-9a-f]{16}E'
LOCATION = (2, r'anon\..+', 0x64a3eb8, 24)
UNWRAP = (9, r'_RNvNtCs\w+_4core6option13unwrap_failed', 0x64df830, 25)
FIELDS = [
    (42, 4, CLONE, 0x521b4d0, 968),
    (72, 4, CLONE, 0x522b500, 772),
    (176, *LOCATION), (182, *UNWRAP), (189, *LOCATION), (195, *UNWRAP),
    (210, 4, DROP, 0x51c82d0, 139),
    (218, 4, '_Unwind_Resume', 0x63f0a50, 0),
    (224, 9, r'_RNvNtCs\w+_4core9panicking16panic_in_cleanup', 0x64df4c0, 20),
]
PANICS = {0x64df830: 0x1680c10, 0x64df4c0: 0x1680cab}


def destination(body, base, off, kind):
    if kind == 2:
        check(body[off-3:off] == b'\x48\x8d\x3d', 'location opcode')
        return base + off + 4 + struct.unpack_from('<i', body, off)[0]
    return v.dest(body, base, off, kind)


def validate(body, base, fields, side):
    check(len(body) == SIZE, 'wrong extent')
    for field, (off, kind, pattern, slot, length) in zip(fields, FIELDS, strict=True):
        check((field['offset'], field['width'], field['kind'], field['addend']) ==
              (off, 4, kind, -4) and re.fullmatch(pattern, field['symbol']) and
              field['symbol_size'] == length, 'wrong field')
        check(field['target_destination'] == slot and
              destination(body, base, off, kind) == field[side + '_destination'], 'wrong destination')


def location(elf, address):
    path = v.got(elf, address)
    length, line, column = struct.unpack('<QII', read(elf, address+8, 16))
    check((length, line, column) == (len(MAP), 306, 46) and
          read(elf, path, length) == MAP, 'map location')
    return dict(file=MAP.decode(), path_va=path, length=length, line=line, column=column)


def witnesses():
    census = json.loads((CENSUS / 'census.json').read_bytes())
    core = json.loads(CORE.read_bytes())
    check(census['target_sha256'] == core['target_sha256'] == v.SHA, 'witness digest')
    trees = {r['start']: r for r in census['windows'] if r['start'] in
             (0x521b4d0, 0x522b500, 0x51c82d0)}
    panics = {r['id']: r for r in core['records']}
    return trees, panics


def check_tree(elf, symbol, rows, witness):
    # Compare against the independent compiler sections for the specific
    # destination. The source census retains unlinked relocation fields.
    base, size = symbol['st_value'], symbol['st_size']
    symbols = elf.get_section(elf.get_section_by_name('.rela.text')['sh_link'])
    actual = []
    section_addends = {}
    for row in rows:
        off = row['r_offset']-base
        if not 0 <= off < size:
            continue
        kind, addend = row['r_info_type'], row['r_addend']
        sym = symbols.get_symbol(row['r_info_sym'])
        if sym['st_info']['type'] == 'STT_SECTION':
            # lld folds local symbols into the section plus their offset.
            section = elf.get_section(sym['st_shndx'])
            check(section.name == {2: '.data.rel.ro', 4: '.text'}[kind] and
                  0 <= addend + 4 < section['sh_size'], 'helper section reference')
            section_addends[str(off)] = [section.name, addend]
            addend = -4
        actual.append((off, kind, addend))
    actual.sort()
    expected = [(r['offset'], r['type'], r['addend']) for r in witness['relocations']]
    check(actual == expected and size == witness['bytes'], 'tree signature')
    offset = witness['source_body_offset']
    ref = (CENSUS / 'bodies.bin').read_bytes()[offset:offset+size]
    check(sha(ref) == witness['source_body_sha256'], 'tree witness hash')
    body = read(elf, base, size)
    fields = [{'offset': off, 'width': 4, 'kind': kind, 'addend': addend}
              for off, kind, addend in actual]
    result = v.compare(body, ref, fields)
    check(result['relocation_qualified'], 'wrong tree specialization')
    return dict(id=witness['id'], section_addends=section_addends,
                compiler_sha256=sha(ref), linked_sha256=sha(body),
                equal_non_relocation_bytes=result['equal_non_relocation_bytes'])


def extract(elf):
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    fn, = [s for s in symbols.iter_symbols() if s.name.startswith('_ZN10tree_clone10tree_clone17h')]
    base = fn['st_value']
    check(fn['st_size'] == SIZE and fn['st_info']['type'] == 'STT_FUNC', 'compiler extent')
    body = read(elf, base, SIZE)
    rows = list(table.iter_relocations())
    selected = sorted((r['r_offset'] - base, r) for r in rows if base <= r['r_offset'] < base+SIZE)
    fields = []
    trees, _ = witnesses()
    for (offset, row), (off, kind, pattern, slot, length) in zip(selected, FIELDS, strict=True):
        sym = symbols.get_symbol(row['r_info_sym'])
        check((offset, row['r_info_type'], row['r_addend']) == (off, kind, -4), 'ELF field')
        check(re.fullmatch(pattern, sym.name) and sym['st_size'] == length, 'ELF symbol')
        address = destination(body, base, off, kind)
        field = dict(offset=off, kind=kind, width=4, addend=-4, symbol=sym.name, symbol_size=length,
                     compiled_destination=address, target_destination=slot)
        if not length:
            check(sym['st_shndx'] == 'SHN_UNDEF', 'expected unwind import')
            field['compiled_jump_slot'] = v.check_plt(elf, address)
        elif kind == 2:
            check(sym['st_value'] == address, 'location symbol')
            field['compiled_location'] = location(elf, address)
        else:
            linked = v.got(elf, address) if kind == 9 else address
            check(linked == sym['st_value'] and sym['st_info']['type'] == 'STT_FUNC', 'callee')
            field['compiled_callee'] = linked
            if kind == 4:
                field['tree'] = check_tree(elf, sym, rows, trees[slot])
        fields.append(field)
    return dict(compiled_start=base, symbol=fn.name, source_body_sha256=sha(body), relocations=fields), body


def build():
    work = v.ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/target')
        subprocess.run(v.BUILD, cwd=HERE, env=env, check=True)
        with open(tmp + '/target/release/tree_clone', 'rb') as handle:
            return extract(ELFFile(handle))


def replay(elf, fdes, record, source):
    trees, panics = witnesses()
    check(fdes[START] == START + SIZE, 'FDE bounds')
    target = read(elf, START, SIZE)
    fields = record['relocations']
    check(sha(source) == record['source_body_sha256'], 'source hash')
    validate(source, record['compiled_start'], fields, 'compiled')
    validate(target, START, fields, 'target')
    for field, (_, kind, pattern, slot, length) in zip(fields, FIELDS, strict=True):
        if not length:
            field['target_jump_slot'] = v.check_plt(elf, slot)
        elif kind == 2:
            field['target_location'] = location(elf, slot)
            expected = dict(field['target_location'], path_va=field['compiled_location']['path_va'])
            check(field['compiled_location'] == expected, 'different panic location')
        elif kind == 9:
            callee = v.got(elf, slot)
            check(callee == PANICS[slot] and fdes[callee] == callee+length, 'panic destination')
            witness = panics[f'node115-std-{callee:x}']
            check(witness['source_symbol'] == field['symbol'] and
                  witness['sha256'] == sha(read(elf, callee, length)), 'panic binding')
            field['target_callee'] = callee
        else:
            witness = trees[slot]
            check(fdes[slot] == slot+length and re.fullmatch(pattern, witness['source_symbol']) and
                  field['tree']['id'] == witness['id'] and
                  field['tree']['compiler_sha256'] == witness['source_body_sha256'], 'tree binding')
            field['target_body_sha256'] = witness['target_body_sha256']
    metrics = v.compare(source, target, fields)
    check(metrics['relocation_qualified'], 'non-relocation difference')
    record.update(metrics, start=START, end=START+SIZE, target_body_sha256=sha(target),
                  target_hex=target.hex())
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
    bad[16] ^= 1
    check(not v.compare(bad, target, fields)['relocation_qualified'], 'length mutation accepted')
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
        record = json.loads(path.read_text(encoding="utf-8"))
        source = bytes.fromhex(body_path.read_text(encoding="utf-8"))
    blob = v.NODE.read_bytes()
    check(sha(blob) == v.SHA, 'node digest')
    fdes = {r['start']: r['end'] for r in v.eh_frame_records(blob)[1]}
    with v.NODE.open('rb') as handle:
        target = replay(ELFFile(handle), fdes, record, source)
    record.update(target_sha256=v.SHA, inputs={n: sha((HERE/n).read_bytes())
                  for n in ('Cargo.toml', 'Cargo.lock', 'main.rs', '../RE-010-node115-dispatch-low-vault-scope/verify.py')}, build=v.BUILD)
    print(HERE.name, v.SHA)
    print('raw equal', record['raw_equal_bytes'], '/', SIZE, 'non-relocation equal',
          record['equal_non_relocation_bytes'], '/', record['non_relocation_bytes'])
    print('Rejected mutations:', controls(record, source, target))
    text = json.dumps(record, indent=2) + '\n'
    if args.write:
        path.write_text(text, encoding="utf-8")
        body_path.write_text(source.hex() + '\n', encoding="utf-8")
    check(text == path.read_text(encoding="utf-8") and source.hex() + '\n' == body_path.read_text(encoding="utf-8"), 'packet drift')


if __name__ == '__main__':
    main()
