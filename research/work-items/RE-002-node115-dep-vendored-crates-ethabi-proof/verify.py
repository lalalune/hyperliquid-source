"""Static RE-002 comparison. Run from the checkout root with Python 3.11+."""
import csv
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END, TABLE = 0x169df80, 0x169e1c4, 0x47b754
DEST = [TABLE, 0x169de60, 0x64e2160, 0x64e2160, 0x64df508, 0x64e2160,
        0x64e2160, 0x6408e00, 0x64df570, 0x169d4d0, 0x445ac1, 0x6408e18, 0x64df6b8]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(condition, message):
    if not condition:
        raise ValueError(message)


def extract(directory):
    # Only export the named reference function and its own switch fixups.
    found = []
    for path in Path(directory).glob('*.ethabi-*.o'):
        with path.open('rb') as stream:
            obj = ELFFile(stream)
            syms = obj.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                if not sym.name.startswith('_ZN6ethabi7encoder19encode_token_append17h'):
                    continue
                section = obj.get_section(sym['st_shndx'])
                check(sym['st_value'] == 0 and sym['st_size'] == section.data_size, 'extent')

                def records(name):
                    rows = []
                    for r in obj.get_section_by_name('.rela' + name).iter_relocations():
                        target = syms.get_symbol(r['r_info_sym'])
                        label = target.name or obj.get_section(target['st_shndx']).name
                        rows.append([r['r_offset'], r['r_info_type'], r['r_addend'], label])
                    return rows

                fixups = records(section.name)
                switch = records(fixups[0][3])
                check(all(row[3] == section.name for row in switch), 'switch section')
                found.append(dict(symbol=sym.name, code=section.data().hex(),
                                  fixups=fixups, switch=switch))
    result, = found
    print(json.dumps(result, indent=2))


def compare(reference, code, table):
    source = bytes.fromhex(reference['code'])
    check(len(source) == len(code) == END - START, 'size')
    ins = {i.address: i for i in MD.disasm(code, START)}
    check(sum(i.size for i in ins.values()) == len(code), 'decode')
    fields = {}
    for i in ins.values():
        if i.disp_size == 4 and any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                                    for o in i.operands):
            fields[i.address - START + i.disp_offset] = i
        elif i.mnemonic == 'jmp' and i.imm_size == 4:
            fields[i.address - START + i.imm_offset] = i
    mask = set()
    for (off, kind, add, label), dest in zip(reference['fixups'], DEST, strict=True):
        i = fields[off]
        check(add == -4 and {2: 'lea', 4: 'jmp', 9: 'call'}[kind] == i.mnemonic, label)
        check(source[off:off+4] == bytes(4), 'RELA placeholder')
        check(START + off + 4 + struct.unpack_from('<i', code, off)[0] == dest, 'destination')
        mask.update(range(off, off+4))
    diff = {j for j in range(len(code)) if source[j] != code[j]}
    check(len(mask) == 52 and not diff - mask, 'body')
    entries = []
    for j, (off, kind, add, _) in enumerate(reference['switch']):
        check(off == 4*j and kind == 2, 'switch fixup')
        target = TABLE + struct.unpack_from('<i', table, off)[0]
        check(target == START + add - off and target in ins, 'switch destination')
        entries.append(target)
    check(len(entries) == 7, 'switch count')
    # Traverse both conditional successors, plus all seven computed cases.
    pending, seen = [START], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.mnemonic == 'ret' or pc in (0x169e18f, 0x169e1be):
            continue
        if i.group(cs.CS_GRP_JUMP):
            if pc == 0x169dfb1:
                pending.extend(entries)
            elif pc != 0x169dfcf:  # direct tail transfer checked above
                pending.append(i.operands[0].imm)
            if i.mnemonic == 'jmp':
                continue
        pending.append(pc + i.size)
    check(all(i.mnemonic == 'nop' for pc, i in ins.items() if pc not in seen), 'CFG')
    return len(diff), len(seen), entries


def main():
    ref = json.loads((HERE / 'reference.json').read_text())
    path = Path('artifacts/node/115/hl-node')
    with path.open('rb') as stream:
        check(hashlib.file_digest(stream, 'sha256').hexdigest() == DIGEST, 'digest')
        print('RE-002 #115', DIGEST)
        elf = ELFFile(stream)

        def read(addr, size):
            stream.seek(next(elf.address_offsets(addr, size)))
            return stream.read(size)

        with open('work/index/node-115-fde.tsv') as idx:
            rows = {int(r['start_va'], 16): r for r in csv.DictReader(idx, delimiter='\t')
                    if r['start_va'] in ('0x169df80', '0x169e1d0', '0x169e5a0')}
        for start, end in [(START, END), (0x169e1d0, 0x169e342), (0x169e5a0, 0x169e649)]:
            fde = int(rows[start]['fde_va'], 16)
            back, delta, size = struct.unpack('<IiI', read(fde+4, 12))
            cie = fde + 4 - back
            check(read(cie+8, 9) == bytes.fromhex('017a5200017810011b'), 'zR pcrel sdata4')
            check(fde+8+delta == start and start+size == end, 'FDE')
            print(f'FDE {fde:#x} [{start:#x},{end:#x})')
            if start != START:
                edge, = [i for i in MD.disasm(read(start, size), start)
                         if i.mnemonic in ('call', 'jmp') and i.operands[0].type == cs.CS_OP_IMM
                         and i.operands[0].imm == START]
                print(hex(edge.address), edge.mnemonic, edge.op_str)
        code, table = read(START, END-START), read(TABLE, 28)
        diff, seen, entries = compare(ref, code, table)
        print(ref['symbol'])
        for name, data in [('reference', bytes.fromhex(ref['code'])), ('target', code)]:
            print(name, hashlib.sha256(data).hexdigest())
        print('580 bytes, raw differing', diff, '13 fields, 528 fixed bytes agree, CFG instructions', seen)
        print('tags 0..6', *map(hex, entries))
        for (offset, kind, _, _), dest in zip(ref['fixups'], DEST):
            print(f'+{offset:#05x} type={kind} -> {dest:#x}')
        expected = {0x6408e00: 0x441145, 0x6408e18: 0x441145, 0x64e2160: 0x169c890,
                    0x64df570: 0x16817e0, 0x64df6b8: 0x1680e80, 0x64df508: 'memcpy'}
        rela = elf.get_section_by_name('.rela.dyn')
        dyn = elf.get_section(rela['sh_link'])
        for addr, info, add in struct.iter_unpack('<QQq', rela.data()):
            if addr in expected:
                value = add if info == 8 else dyn.get_symbol(info >> 32).name
                check(value == expected.pop(addr) and (info == 8 or
                      (info & 0xffffffff == 6 and add == 0)), 'dynamic binding')
                print(hex(addr), '=>', hex(value) if info == 8 else value)
        check(not expected, 'missing RELA')
        for addr, line, col in [(0x6408e00, 43, 49), (0x6408e18, 176, 14)]:
            length, row, column = struct.unpack('<QII', read(addr+8, 16))
            name = read(0x441145, length)
            check((row, column) == (line, col) and
                  name == b'/home/ubuntu/hl/code_Mainnet/z_vendor/ethabi/src/encoder.rs', 'location')
            print(name.decode(), row, column)
        check(read(0x445ac1, 27) == b'\x18Unhandled nested token: \xc0\0', 'format')
        for which, off, reason in [('code', 0x18, 'body'), ('code', 0x7e, 'destination'),
                                   ('table', 0, 'switch destination')]:
            a, b = bytearray(code), bytearray(table)
            buf = a if which == 'code' else b
            buf[off] ^= 1
            try:
                compare(ref, bytes(a), bytes(b))
            except ValueError as exc:
                check(str(exc) == reason, 'unexpected rejection')
                print(f'rejected {which}+{off:#x}: {exc}')
            else:
                raise ValueError('accepted corruption')


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--extract':
        extract(sys.argv[2])
    else:
        main()
