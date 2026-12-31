"""RE-010 #3924. Check the linked transfer payload clone at 0x5133830."""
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
START, SIZE = 0x5133830, 271
# Reuse three independently anchored SpotSend calls. Add sized release
# and unwind, each checked against a separate call in a lower wrapper.
ALLOC, COPY, ERROR = (row[1:] for row in spot.FIELDS[2:])
FREE = (9, '_rjem_sdallocx', 0x64df4a0, 0x635de30, 165, 0x2c002a0)
RESUME = (4, '_Unwind_Resume', 0x63f0a50, None, 0, 0x2c09fe2)
FIELDS = [(59, *ALLOC), (86, *COPY), (115, *ALLOC), (140, *COPY),
          (221, *ERROR), (235, *ERROR), (259, *FREE), (267, *RESUME)]


def resolve(elf, kind, slot, name):
    if kind == 4:
        return None, v.check_plt(elf, slot)
    return spot.resolve(elf, kind, slot, name), None


def validate(body, base, fields, side):
    check(len(body) == SIZE, 'wrong extent')
    for field, (off, kind, pattern, slot, callee, *_) in zip(fields, FIELDS, strict=True):
        check((field['offset'], field['width'], field['kind'], field['addend']) ==
              (off, 4, kind, -4) and re.fullmatch(pattern, field['symbol']), 'wrong field')
        check(field['target_destination'] == slot and field['target_callee'] == callee and
              v.dest(body, base, off, kind) == field[side + '_destination'], 'wrong destination')


def extract(elf):
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    fn, = [s for s in symbols.iter_symbols() if s.name.startswith('_ZN14transfer_clone14transfer_clone17h')]
    base = fn['st_value']
    check(fn['st_size'] == SIZE and fn['st_info']['type'] == 'STT_FUNC', 'compiler extent')
    body = read(elf, base, SIZE)
    rows = sorted((r['r_offset'] - base, r) for r in table.iter_relocations()
                  if base <= r['r_offset'] < base + SIZE)
    fields = []
    for (offset, row), (off, kind, pattern, slot, callee, *_) in zip(rows, FIELDS, strict=True):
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
        with open(tmp + '/target/release/transfer_clone', 'rb') as handle:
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
    check(fdes[START] == START + SIZE, 'FDE bounds')
    target = read(elf, START, SIZE)
    fields = record['relocations']
    check(sha(source) == record['source_body_sha256'], 'source hash')
    validate(source, record['compiled_start'], fields, 'compiled')
    validate(target, START, fields, 'target')
    for field, (_, kind, _, slot, address, length, site) in zip(fields, FIELDS, strict=True):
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
    bad[31] ^= 1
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
    print('raw equal', record['raw_equal_bytes'], '/', SIZE, 'non-relocation equal',
          record['equal_non_relocation_bytes'], '/', record['non_relocation_bytes'])
    print('Rejected mutations:', controls(record, source, target))
    text = json.dumps(record, indent=2, sort_keys=True) + '\n'
    if args.write:
        path.write_text(text)
        body_path.write_text(source.hex() + '\n')
    check(text == path.read_text() and source.hex() + '\n' == body_path.read_text(), 'packet drift')


if __name__ == '__main__':
    main()
