"""RE-010 #3924. Check the linked HIP3 row clone at 0x23224f0."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-node115-dispatch-low-spot-keys/verify.py'
spec = importlib.util.spec_from_file_location('spot_keys_115', BASE)
spot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(spot)
v = spot.v
check, read, sha = v.check, v.read, v.sha
START, SIZE = 0x23224f0, 175
# Reuse independently anchored allocation and error calls from SpotSend.
ALLOC, ERROR = (spot.FIELDS[i][1:] for i in (2, 4))
FIELDS = [(33, *ALLOC), (171, *ERROR)]
COMPILED_FIELDS = [(38, *ERROR), (59, *ALLOC), (191, *ERROR)]
COMPILED_SIZE = 195


def resolve(elf, kind, slot, name):
    if kind == 4:
        return None, v.check_plt(elf, slot)
    return spot.resolve(elf, kind, slot, name), None


def validate(body, base, fields, side):
    expected = COMPILED_FIELDS if side == 'compiled' else FIELDS
    check(len(body) == (COMPILED_SIZE if side == 'compiled' else SIZE), 'wrong extent')
    for field, (off, kind, pattern, slot, callee, *_) in zip(fields, expected, strict=True):
        check((field['offset'], field['width'], field['kind'], field['addend']) ==
              (off, 4, kind, -4) and re.fullmatch(pattern, field['symbol']), 'wrong field')
        check(field['target_destination'] == slot and field['target_callee'] == callee and
              v.dest(body, base, off, kind) == field[side + '_destination'], 'wrong destination')


def extract(elf):
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    fn, = [s for s in symbols.iter_symbols() if s.name.startswith('_ZN9row_clone9row_clone17h')]
    base = fn['st_value']
    check(fn['st_size'] == COMPILED_SIZE and fn['st_info']['type'] == 'STT_FUNC', 'compiler extent')
    body = read(elf, base, COMPILED_SIZE)
    rows = sorted((r['r_offset'] - base, r) for r in table.iter_relocations()
                  if base <= r['r_offset'] < base + COMPILED_SIZE)
    fields = []
    for (offset, row), (off, kind, pattern, slot, callee, *_) in zip(rows, COMPILED_FIELDS, strict=True):
        sym = symbols.get_symbol(row['r_info_sym'])
        check((offset, row['r_info_type'], row['r_addend']) == (off, kind, -4), 'ELF field')
        check(re.fullmatch(pattern, sym.name), 'wrong callee')
        address = v.dest(body, base, off, kind)
        linked, jump = resolve(elf, kind, address, sym.name)
        field = dict(offset=off, kind=kind, width=4, addend=-4, symbol=sym.name,
                     compiled_destination=address, target_destination=slot,
                     compiled_callee=linked, target_callee=callee)
        if linked is not None:
            check(linked == sym['st_value'] and sym['st_info']['type'] == 'STT_FUNC'
                  and sym['st_size'] > 0, 'linked symbol')
            field['compiled_size'] = sym['st_size']
            field['compiled_sha256'] = sha(read(elf, linked, sym['st_size']))
        else:
            check(sym['st_shndx'] == 'SHN_UNDEF', 'import')
        if jump is not None:
            field['compiled_jump_slot'] = jump
        fields.append(field)
    return dict(compiled_start=base, symbol=fn.name, source_body_sha256=sha(body), relocations=fields), body


def build():
    work = v.ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + '/home', CARGO_TARGET_DIR=tmp + '/target')
        subprocess.run(v.BUILD, cwd=HERE, env=env, check=True)
        with open(tmp + '/target/release/row_clone', 'rb') as handle:
            return extract(ELFFile(handle))


def helper_symbols():
    # Resolve stripped internal destinations independently of the peer calls.
    jem = json.loads((HERE.parent / 'RE-002-node115-jemalloc-source-link/linked-comparison.json').read_bytes())
    raw = json.loads((HERE.parent / 'RE-001-node115-reserve-growth/comparison.json').read_bytes())
    check(jem['target_sha256'] == raw['target_sha256'] == v.SHA, 'helper target')
    names = {r['start']: r['builds'][0]['symbol'] for r in jem['records']
             if r['start'] in (0x6355830, 0x635de30)}
    names.update({int(r['start'], 16): r['symbol'] for r in raw['records']})
    return names


def replay(elf, fdes, record, source):
    names = helper_symbols()
    check(fdes[START] == START + SIZE and START < 0x51c1890, 'FDE bounds')
    check(fdes[0x29467e0] == 0x2947ff0, 'caller FDE')
    check(v.dest(read(elf, 0x2947b2b, 5), 0x2947b2b, 1, 4) == START, 'HIP3 caller')
    target = read(elf, START, SIZE)
    fields = record['relocations']
    check(sha(source) == record['source_body_sha256'], 'source hash')
    validate(source, record['compiled_start'], fields, 'compiled')
    target_fields = [dict(fields[1], offset=33), dict(fields[2], offset=171)]
    validate(target, START, target_fields, 'target')
    for field, (_, kind, _, slot, address, length, site) in zip(target_fields, FIELDS, strict=True):
        width = 5 if kind == 4 else 6
        check(v.dest(read(elf, site, width), site, width-4, kind) == slot, 'peer binding')
        linked, jump = resolve(elf, kind, slot, field['symbol'])
        check(linked == address, 'node callee')
        field['peer_call'] = site
        if jump is not None:
            field['target_jump_slot'] = jump
        if address is not None:
            check(names[address] == field['symbol'], 'helper symbol')
            check(fdes[address] == address + length, 'node callee extent')
            field.update(target_size=length, target_sha256=sha(read(elf, address, length)))
    record.update(status='partial-extent-mismatch', compiled_size=len(source),
                  target_size=len(target), start=START, end=START+SIZE,
                  target_relocations=target_fields,
                  target_body_sha256=sha(target), target_hex=target.hex(),
                  caller=0x2947b2b, registered=False)
    return target


def controls(record, source, target):
    count = 0
    for side, base, body, fields in [
        ('compiled', record['compiled_start'], source, record['relocations']),
        ('target', START, target, record['target_relocations'])]:
        validate(body, base, fields, side)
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
        bad = bytearray(body)
        bad[0] ^= 1
        check(sha(bad) != sha(body), 'body mutation accepted')
        count += 1
    check(len(source) != len(target), 'partial candidate unexpectedly has equal extent')
    return count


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
    blob = v.NODE.read_bytes()
    check(sha(blob) == v.SHA, 'node digest')
    fdes = {r['start']: r['end'] for r in v.eh_frame_records(blob)[1]}
    with v.NODE.open('rb') as handle:
        target = replay(ELFFile(handle), fdes, record, source)
    record.update(target_sha256=v.SHA, inputs={n: sha((HERE/n).read_bytes())
                  for n in ('Cargo.toml', 'Cargo.lock', 'main.rs', '../RE-010-node115-dispatch-low-spot-keys/verify.py', '../RE-010-node115-dispatch-low-vault-scope/verify.py')}, build=v.BUILD)
    print(HERE.name, v.SHA)
    print('PARTIAL: compiled', len(source), 'bytes; target', SIZE, 'bytes; no registration.')
    print('Rejected mutations:', controls(record, source, target))
    text = json.dumps(record, indent=2, sort_keys=True) + '\n'
    if args.write:
        path.write_text(text)
        body_path.write_text(source.hex() + '\n')
    check(text == path.read_text() and source.hex() + '\n' == body_path.read_text(), 'packet drift')


if __name__ == '__main__':
    main()
