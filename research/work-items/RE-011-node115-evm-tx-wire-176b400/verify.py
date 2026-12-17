"""Static #115 transaction-to-wire comparison. Only rustc produces candidate bytes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x176b400, 0x176b88e
RUST = ['rustc', '+1.95.0', '--crate-name', 'evm_tx_wire', '--edition=2021',
        '--crate-type=lib', '--emit=obj', '-Copt-level=3', '-Ccodegen-units=1',
        '-Coverflow-checks=yes']
# In object order. Check role and exact landing independently of the mask.
TARGETS = [
    (2, '.rodata.wire', 0x4813c0),
    (4, 'from_iter_in_place', 0x1769260),
    (4, 'AccessList', 0x176c000),
    (4, '_Unwind_Resume', 0x63f0a50),
    (9, 'panic_in_cleanup', 0x64df4c0),
]


def check(value, why):
    if not value:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(data, offset):
    return struct.unpack_from('<i', data, offset)[0]


def relocations(elf, section):
    rel = elf.get_section_by_name('.rela' + section)
    check(rel['sh_info'] == elf.get_section_index(section), 'wrong relocation section')
    symbols = elf.get_section(rel['sh_link'])
    rows = []
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name
        if sym['st_info']['type'] == 'STT_SECTION':
            name = elf.get_section(sym['st_shndx']).name
        rows.append(dict(offset=r['r_offset'], width=4, kind=r['r_info_type'],
                         object_symbol=name, addend=r['r_addend']))
    return rows


def build(source):
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        path = Path(tmp)
        (path / 'lib.rs').write_text(source)
        subprocess.run(RUST + ['lib.rs', '-o', 'tx.o'], cwd=tmp, check=True)
        with (path / 'tx.o').open('rb') as f:
            elf = ELFFile(f)
            sym, = elf.get_section_by_name('.symtab').get_symbol_by_name('wire')
            body = elf.get_section_by_name('.text.wire').data()
            check(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
                  and sym['st_shndx'] == elf.get_section_index('.text.wire')
                  and sym['st_size'] == len(body), 'incomplete function')
            table = elf.get_section_by_name('.rodata.wire').data()
            return (body, relocations(elf, '.text.wire'), table, relocations(elf, '.rodata.wire'))


def evidence():
    data = NODE.read_bytes()
    check(sha(data) == DIGEST, 'wrong node')
    frames = subprocess.check_output(['readelf', '-wf', NODE])
    fdes = [(int(s, 16), int(e, 16)) for s, e in
            re.findall(rb'FDE .*?pc=([\da-f]+)\.\.([\da-f]+)', frames)]
    check([(s, e) for s, e in fdes if s < END and START < e] == [(START, END)], 'FDE')
    with NODE.open('rb') as f:
        elf = ELFFile(f)

        def at(va, length):
            off, = elf.address_offsets(va, length)
            return data[off:off+length]

        rel = elf.get_section_by_name('.rela.dyn').data()
        for slot, dest in [(0x64e22c8, START), (0x64df4c0, 0x1680cab)]:
            check(struct.pack('<QQq', slot, 8, dest) in rel, 'RELATIVE slot')
        panic = at(0x1680cab, 20)
        check(at(0x1680cb6 + i32(panic, 7), 36) == b'panic in a destructor during cleanup',
              'panic literal')
        plt = at(0x63f0a50, 6)
        check(plt[:2] == b'\xff\x25', 'PLT jump')
        slot = 0x63f0a56 + i32(plt, 2)
        jumps = elf.get_section_by_name('.rela.plt')
        r, = [r for r in jumps.iter_relocations() if r['r_offset'] == slot]
        check(r['r_info_type'] == 7 and
              elf.get_section(jumps['sh_link']).get_symbol(r['r_info_sym']).name == '_Unwind_Resume',
              'unwind import')
        for s, e, digest in [
            (0x1769260, 0x1769424, 'e4eb34afcc32be6db055e5ee9a09b4ae1cb476296586cdaebdb2642ff28ea7f8'),
            (0x176c000, 0x176c080, '7464905db3f8c661bb16f11561f7866b1bba45f3985fdb6257c762a7b2d84067'),
        ]:
            check((s, e) in fdes and sha(at(s, e-s)) == digest, 'callee binding')
        return at(START, END-START), at(0x4813c0, 20)


def compare(candidate, target, table):
    body, rows, raw_table, entries = candidate
    check(len(body) == len(target) == END-START, 'extent')
    mask, bindings = set(), {}
    for row, (kind, role, expected) in zip(rows, TARGETS, strict=True):
        off, name = row['offset'], row['object_symbol']
        check(role in name and row['kind'] == kind and row['addend'] == -4, 'symbol role')
        check(body[off:off+4] == bytes(4), 'nonzero RELA operand')
        dest = START + off + 4 + i32(target, off)
        check(dest == expected, 'destination')
        check(name not in bindings and dest not in bindings.values(), 'non-bijective symbol map')
        bindings[name] = dest
        mask.update(range(off, off+4))
    check(len(mask) == 20, 'overlapping relocations')
    diffs = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
    check(not set(diffs) - mask, 'non-relocation difference')
    check(raw_table == bytes(20) and len(entries) == 5, 'table extent')
    arms = []
    for i, row in enumerate(entries):
        check(row['kind'] == 2 and row['object_symbol'] == '.text.wire'
              and row['offset'] == 4*i, 'jump relocation')
        # PC32 at entry i is relative to that entry. Dispatch adds the table base.
        offset = row['addend'] - 4*i
        check(0 <= offset < len(body) and START+offset == 0x4813c0+i32(table, 4*i),
              'jump table mismatch')
        arms.append(offset)
    return dict(node_sha256=DIGEST, start=START, end=END, target_sha256=sha(target),
                source_sha256=sha(body), raw_equal=len(body)-len(diffs), raw_diff_offsets=diffs,
                non_relocation_equal=len(body)-len(mask), non_relocation_diffs=0,
                relocations=rows, destinations=bindings, table_relocations=entries,
                table_target_hex=table.hex(), arm_offsets=arms)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    (ROOT / 'work').mkdir(exist_ok=True)
    print(HERE.name, DIGEST)
    print(' '.join(RUST), 'lib.rs -o tx.o')
    print(subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    target, table = evidence()
    source = (HERE / 'lib.rs').read_text()
    candidate = build(source)
    check(candidate == build(source), 'second build differs')
    result = compare(candidate, target, table)
    print(json.dumps(result, indent=2))
    for label, old, new in [
        ('nonce truncation', 'chain_id,\n            nonce,\n            gas_limit,',
         'chain_id,\n            nonce: nonce as u32 as u64,\n            gas_limit,'),
        ('wire tag order', 'Legacy(TxLegacyWire),\n    Eip2930(TxEip2930Wire),',
         'Eip2930(TxEip2930Wire),\n    Legacy(TxLegacyWire),'),
    ]:
        left, sep, right = source.rpartition(old)
        check(sep, 'variant anchor')
        variant = build(left + new + right)
        try:
            compare(variant, target, table)
        except ValueError as err:
            print(label, len(variant[0]), 'rejected:', err)
        else:
            raise ValueError('accepted ' + label)
    for label, pos in [('opcode', 0), ('call', 0x12c), ('table', len(target)+4)]:
        corrupt = bytearray(target + table)
        corrupt[pos] ^= 1
        try:
            compare(candidate, corrupt[:len(target)], corrupt[len(target):])
        except ValueError as err:
            print(label, 'rejected:', err)
        else:
            raise ValueError('accepted ' + label)
    for name, value in [('wire.bin', candidate[0]),
                        ('records.json', (json.dumps(result, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / name).write_bytes(value)
        check((HERE / name).read_bytes() == value, 'stale ' + name)


if __name__ == '__main__':
    main()
