"""RE-010 #3924. Check the linked group router without placing any operands."""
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
PROBE = HERE.parent / 'RE-010-node115-action-check-2bdb920/probe.json'
CLASSIFIER = HERE.parent / 'RE-010-node115-dispatch-low-asset-scopes/lib'
RESOLVE = HERE.parent / 'RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src'
START, SIZE, TABLE = 0x2bdb920, 374, 0x60a1f0
# Displacement offset, role, target, target FDE length, classifier call
# offsets (source, target). The vault selectors have no asset classifier.
EDGES = [
    (133, 'order', 0x25e4260, 548, [175], [175]),
    (150, 'liquidate', 0x262bc00, 1659, [102, 1714], [104, 1144]),
    (175, 'cancel_by_cloid', 0x250f3d0, 580, [207], [207]),
    (205, 'batch', 0x25e4030, 548, [175], [175]),
    (255, 'vault_distribute', 0x283c800, 129, [], []),
    (272, 'create_vault', 0x283b520, 129, [], []),
    (289, 'cancel', 0x2608f40, 564, [192], [192]),
    (306, 'vault_modify', 0x283c0b0, 129, [], []),
    (328, 'vault_transfer', 0x283c800, 129, [], []),
    (349, 'asset', 0x25e3b00, 323, [53], [53]),
    (365, 'net', 0x25e3c50, 981, [520], [536]),
]
FIELDS = [(23, 'table', TABLE)] + [edge[:3] for edge in EDGES]


def arm_offsets():
    probe = json.loads(PROBE.read_bytes())
    check(probe['target_sha256'] == v.SHA, 'prior probe digest')
    blocks = {i: int(block, 16)-START for block, tags in probe['arm_blocks'].items() for i in tags}
    return [blocks[i] for i in range(92)]


def decode_table(data, address, base):
    offsets = [address + d - base for d in struct.unpack('<92i', data)]
    check(offsets == arm_offsets(), 'table destination')
    return offsets


def role_symbol(role, symbol):
    if role == 'table':
        return symbol == '.rodata'
    path = str(len(role)) + role
    if 'vault' in role:
        path *= 2
    return re.fullmatch('_ZN6groups' + path + '17h[0-9a-f]{16}E', symbol)


def validate(body, base, fields, side):
    check(len(body) == SIZE, 'router extent')
    for f, (off, role, address) in zip(fields, FIELDS, strict=True):
        kind = 2 if role == 'table' else 4
        check((f['offset'], f['width'], f['kind'], f['role']) == (off, 4, kind, role)
              and role_symbol(role, f['symbol']), 'field or symbol')
        if kind == 2:
            check(body[off-3:off] == b'\x48\x8d\x0d', 'table opcode')
            dest = base+off+4+struct.unpack_from('<i', body, off)[0]
        else:
            check(f['addend'] == -4, 'call addend')
            dest = v.dest(body, base, off, kind)
        check(f['compiled_destination'] == f['symbol_va']+f['addend']+4 and
              f['target_destination'] == address and dest == f[side+'_destination'], 'destination')


def classifier_sites(elf, rels, symbols, callee, offsets):
    sites = []
    for off in offsets:
        base = callee['st_value']
        r = rels[base+off]
        sym = symbols.get_symbol(r['r_info_sym'])
        check((r['r_info_type'], r['r_addend']) == (9, -4) and
              re.fullmatch('_ZN10classifier7resolve13asset_46aac0017h[0-9a-f]{16}E', sym.name),
              'classifier symbol')
        got = v.dest(read(elf, base, callee['st_size']), base, off, 9)
        check(v.got(elf, got) == sym['st_value'], 'classifier GOT')
        sites.append(dict(offset=off, slot=got, address=sym['st_value']))
    return sites


def extract(elf):
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    fn, = [s for s in symbols.iter_symbols() if re.fullmatch(
        '_ZN6groups6router5check17h[0-9a-f]{16}E', s.name)]
    base = fn['st_value']
    check(fn['st_size'] == SIZE and fn['st_info']['type'] == 'STT_FUNC', 'linked symbol')
    body = read(elf, base, SIZE)
    rels = {r['r_offset']: r for r in table.iter_relocations()}
    offsets = sorted(a-base for a in rels if base <= a < base+SIZE)
    check(offsets == [o for o, _, _ in FIELDS], 'relocation list')
    fields = []
    for index, (off, role, target) in enumerate(FIELDS):
        r = rels[base+off]
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name
        if not index:
            check(sym['st_info']['type'] == 'STT_SECTION', 'table section')
            name = elf.get_section(sym['st_shndx']).name
        f = dict(offset=off, kind=r['r_info_type'], width=4, addend=r['r_addend'],
                 role=role, symbol=name, symbol_va=sym['st_value'], target_destination=target,
                 compiled_destination=sym['st_value']+r['r_addend']+4)
        if index:
            check(sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] > 0, 'callee symbol')
            code = read(elf, sym['st_value'], sym['st_size'])
            f.update(compiled_length=len(code), compiled_sha256=sha(code),
                     classifiers=classifier_sites(elf, rels, symbols, sym, EDGES[index-1][4]))
            if not f['classifiers']:
                f['vault_hex'] = code.hex()
        fields.append(f)
    validate(body, base, fields, 'compiled')
    addr = fields[0]['compiled_destination']
    raw = read(elf, addr, 368)
    arms = decode_table(raw, addr, base)
    section = elf.get_section_by_name('.rela.rodata')
    symtab = elf.get_section(section['sh_link'])
    rows = sorted((r['r_offset']-addr, r) for r in section.iter_relocations()
                  if addr <= r['r_offset'] < addr+368)
    for i, (off, row) in zip(range(92), rows, strict=True):
        sym = symtab.get_symbol(row['r_info_sym'])
        check((off, row['r_info_type'], sym['st_info']['type']) == (4*i, 2, 'STT_SECTION')
              and elf.get_section(sym['st_shndx']).name == '.text'
              and sym['st_value']+row['r_addend']-off == base+arms[i], 'table PC32')
    return dict(compiled_start=base, compiled_symbol=fn.name, source_body_sha256=sha(body),
                compiled_table_hex=raw.hex(), relocations=fields), body


def build():
    work = v.ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        env = dict(os.environ, CARGO_HOME=tmp+'/home', CARGO_TARGET_DIR=tmp+'/target')
        subprocess.run(v.BUILD, cwd=HERE, env=env, check=True)
        with open(tmp+'/target/release/groups', 'rb') as handle:
            return extract(ELFFile(handle))


def controls(source, target, record):
    fields = record['relocations']
    for side, base, code in [('compiled', record['compiled_start'], source), ('target', START, target)]:
        for field in fields:
            bad = bytearray(code)
            bad[field['offset']] ^= 1
            try:
                validate(bad, base, fields, side)
            except ValueError as exc:
                check(str(exc) == 'destination', 'unrelated control failure')
            else:
                raise ValueError('redirected edge accepted')
    for off in (0xc0, 0xe3):
        check(source[off:off+4] == struct.pack('<I', 10001), 'guard constant')
        bad = bytearray(source)
        bad[off] ^= 1
        check(not v.compare(bad, target, fields)['relocation_qualified'], 'guard mutation accepted')


def replay(elf, fdes, record, source):
    check(fdes[START] == START+SIZE and sha(source) == record['source_body_sha256'], 'bounds or hash')
    target = read(elf, START, SIZE)
    check(sha(target) == json.loads(PROBE.read_bytes())['target_body_sha256'], 'prior body')
    fields = record['relocations']
    validate(source, record['compiled_start'], fields, 'compiled')
    validate(target, START, fields, 'target')
    raw = read(elf, TABLE, 368)
    arms = decode_table(raw, TABLE, START)
    decode_table(bytes.fromhex(record['compiled_table_hex']), fields[0]['compiled_destination'],
                 record['compiled_start'])
    check(v.got(elf, 0x64e5b38) == 0x46aac00 and fdes[0x46aac00] == 0x46aac00+558,
          'classifier reference')
    for f, (_, role, addr, size, built, native) in zip(fields[1:], EDGES, strict=True):
        check(fdes[addr] == addr+size, 'target callee FDE')
        callee = read(elf, addr, size)
        f.update(target_length=size, target_sha256=sha(callee), target_classifier_offsets=native)
        check([c['offset'] for c in f['classifiers']] == built, 'classifier sites')
        for off in native:
            check(v.dest(callee, addr, off, 9) == 0x64e5b38, 'target classifier call')
        if not native:
            code = bytes.fromhex(f['vault_hex'])
            check(sha(code) == f['compiled_sha256'] and len(code) == size, 'vault symbol')
            masks = []
            for off, kind, _, dest, _ in v.FIELDS:
                check(v.dest(callee, addr, off, kind) == dest, 'vault peer')
                masks.append(dict(offset=off, kind=kind, addend=-4))
            check(v.compare(code, callee, masks)['relocation_qualified'], 'vault selector')
        print(role, hex(f['compiled_destination']), f['compiled_length'], '->', hex(addr), size)
    metrics = v.compare(source, target, fields)
    check(metrics['relocation_qualified'], 'router mismatch')
    record.update(metrics, start=START, end=START+SIZE, source_offset=0, target_hex=target.hex(),
                  target_body_sha256=sha(target), target_table_hex=raw.hex(), arm_offsets=arms)
    controls(source, target, record)
    print('92/92 table destinations, 11/11 calls, rejected 24 redirects and 2 limit changes')
    print(hex(START), 'raw', metrics['raw_equal_bytes'], '/', SIZE, 'outside fields',
          metrics['equal_non_relocation_bytes'], '/', metrics['non_relocation_bytes'])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--rebuild', action='store_true')
    args = parser.parse_args()
    path, body = HERE/'records.json', HERE/'rebuilt.hex'
    print(HERE.name, v.SHA)
    if args.rebuild or args.write:
        record, source = build()
        check((record, source) == build(), 'two-build mismatch')
        print('Two empty-home offline builds agree on the router, table and linked destinations.')
    else:
        record, = json.loads(path.read_bytes())['records']
        source = bytes.fromhex(body.read_text())
    blob = v.NODE.read_bytes()
    check(sha(blob) == v.SHA, 'wrong node digest')
    fdes = {r['start']:r['end'] for r in v.eh_frame_records(blob)[1]}
    with v.NODE.open('rb') as handle:
        replay(ELFFile(handle), fdes, record, source)
    inputs = [HERE/p for p in ['main.rs', 'Cargo.toml', 'Cargo.lock']]
    inputs += [CLASSIFIER/p for p in ['lib.rs', 'err.rs', 'Cargo.toml']]
    inputs += [RESOLVE/p for p in ['meta.rs', 'dexes.rs', 'resolve.rs']]
    inputs += [BASE, PROBE, v.ROOT/'src/node115-alt-trading-first-party/src/l1_map.rs']
    hashes = {str(p.relative_to(v.ROOT)): sha(p.read_bytes()) for p in inputs}
    result = dict(target_sha256=v.SHA, build=v.BUILD, inputs=hashes, records=[record])
    text = json.dumps(result, indent=2)+'\n'
    if args.write:
        path.write_text(text)
        body.write_text(source.hex()+'\n')
    check(text == path.read_text() and source.hex()+'\n' == body.read_text(), 'packet drift')


if __name__ == '__main__':
    main()
