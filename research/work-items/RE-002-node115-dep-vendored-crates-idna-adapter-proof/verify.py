"""Static #115 check. Run from the repository root, no downloads or target execution."""
from hashlib import sha256
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
OLD = HERE.parent / 'RE-002-node115-vendor-overflow-census'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
JOIN, BIDI = 0x2e9eaf0, 0x2e9ef80
LOG = (HERE / 'source.log').read_text().splitlines()
MASKS = {line.split()[0]: int(line.split()[1], 16) for line in LOG if '_MASK ' in line}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def rip(ins):
    mem = ins.operands[-1].mem
    require(mem.base == X86_REG_RIP, 'RIP operand')
    return ins.address + ins.size + mem.disp


def decode(body, start):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    result = list(md.disasm(body, start))
    require(sum(i.size for i in result) == len(body), 'incomplete decoding')
    return result


def predicates(bodies):
    rows = []
    for start, loc in [(JOIN, 0x64602b0), (BIDI, 0x6460118)]:
        seq = decode(bodies[start], start)
        by_va = {i.address: i for i in seq}
        cold = set()
        for i, ins in enumerate(seq):
            if ins.mnemonic == 'lea' and ins.op_str.startswith('rdi, [rip') and rip(ins) == loc:
                call = seq[i+1]
                require(call.mnemonic == 'call' and rip(call) == 0x64df840, 'panic slot')
                cold.add(ins.address)
        for i, branch in enumerate(seq):
            if branch.mnemonic not in ('ja', 'jae') or branch.operands[0].imm not in cold:
                continue
            cmp = seq[i-1]
            if cmp.mnemonic == 'mov':
                require(cmp.op_str == 'r12, qword ptr [rsp + 0x20]', 'flag preservation')
                cmp = seq[i-2]
            require(cmp.mnemonic == 'cmp' and cmp.operands[1].imm ==
                    (31 if branch.mnemonic == 'ja' else 32), 'guard')
            reg = cmp.op_str.split(',')[0]
            if start == JOIN:
                require(reg == 'ecx' and [(x.mnemonic, x.op_str) for x in seq[i+1:i+4]] ==
                        [('mov', 'eax, 1'), ('shl', 'eax, cl'), ('cmp', 'ecx, 5')] and
                        seq[i+4].mnemonic == 'jne', 'joining shift')
                test = by_va[seq[i+4].operands[0].imm]
                require(test.mnemonic == 'test' and test.op_str.startswith('al, ') and
                        by_va[test.address + test.size].mnemonic == 'je', 'joining test')
                value = test.operands[1].imm
            else:
                load, test = seq[i+1:i+3]
                if load.mnemonic == 'bt':
                    load, test = by_va[0x2ea0f37], load
                require(load.mnemonic == 'mov' and test.mnemonic == 'bt' and
                        test.op_str == load.op_str.split(',')[0] + ', ' +
                        reg.replace('r14b', 'r14d'), 'bidi test')
                value = load.operands[1].imm
            rows.append((branch.address, branch.operands[0].imm, test.address, value))
    names = ['LEFT_OR_DUAL_JOINING', 'RIGHT_OR_DUAL_JOINING', 'RTL', 'FIRST_BC',
             'LAST_RTL', 'MIDDLE_RTL', 'LAST_LTR', 'MIDDLE_LTR']
    require(len(rows) == len(names), 'guard count')
    for row, name in zip(rows, names):
        require(row[-1] == MASKS[name + '_MASK'], 'mask')
    return rows


def main():
    with open('artifacts/node/115/hl-node', 'rb') as file:
        data = file.read()
        require(sha256(data).hexdigest() == SHA, 'digest')
        elf = ELFFile(file)
        segments = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        rela = elf.get_section_by_name('.rela.dyn').data()

    def read(va, size):
        for s in segments:
            off = va - s['p_vaddr']
            if 0 <= off <= s['p_filesz'] - size:
                pos = s['p_offset'] + off
                return data[pos:pos+size]
        raise ValueError(hex(va))

    rel = {slot: dest for slot, info, dest in struct.iter_unpack('<QQq', rela) if info == 8}
    print('RE-002 #3929 node115', SHA)
    bodies = {}
    for fde, cie, start, size in [(0xd9e370, 0xca6ed8, JOIN, 1160),
                                  (0x11ba6cc, 0x103d604, BIDI, 10767),
                                  (0xcc32e8, 0xca6ed8, 0x1681e00, 25)]:
        back, delta, span = struct.unpack('<IiI', read(fde+4, 12))
        require((fde+4-back, fde+8+delta, span) == (cie, start, size), 'FDE')
        bodies[start] = read(start, size)
        print('FDE', hex(fde), hex(start), size, sha256(bodies[start]).hexdigest())
    for slot, path, line, col in [(0x64602b0, 'idna_adapter/src/lib.rs', 33, 5),
                                   (0x6460118, 'idna_adapter/src/lib.rs', 50, 5),
                                   (0x6460130, 'idna/src/uts46.rs', 1122, 21),
                                   (0x6460268, 'idna/src/uts46.rs', 1112, 21)]:
        length, n, c = struct.unpack('<QII', read(slot+8, 16))
        require((n, c) == (line, col) and read(rel[slot], length).decode() ==
                '/home/ubuntu/hl/code_Mainnet/z_vendor/' + path, 'location')
        print(hex(slot), hex(rel[slot]), path, n, c)
    require(LOG[0] == 'idna_adapter-1.2.0 [(33, 5), (50, 5)]', 'source coordinates')
    panic = decode(bodies[rel[0x64df840]], 0x1681e00)
    message = read(rip(panic[3]), panic[4].operands[1].imm)
    require(message == b'attempt to shift left with overflowattempt to shift right with overflow',
            'overflow message')
    print('panic', message, 'next', hex(rel[rip(panic[5])]))
    outer = decode(bodies[BIDI], BIDI)
    by_va = {i.address: i for i in outer}
    for edge, slot in [(0x2e9f1c8, 0x6460130), (0x2e9f578, 0x6460268)]:
        branch = by_va[edge]
        load = by_va[branch.operands[0].imm]
        require(branch.mnemonic == 'je' and load.mnemonic == 'lea' and
                rip(load) == slot, 'UTS46 location edge')
        print('uts46 edge', hex(edge), hex(load.address), hex(slot))
    calls = [i.address for i in outer if i.mnemonic == 'call' and i.op_str == hex(JOIN)]
    require(calls == [0x2e9f4d1, 0x2ea05be], 'callers')
    print('calls to check_label', *map(hex, calls))
    for row in predicates(bodies):
        print('guard cold test mask', *map(hex, row))

    census = json.loads((OLD / 'census.json').read_text())
    r, = [r for r in census['records'] if r['start'] == JOIN]
    offset = r['source_offset']
    src = (OLD / 'bodies.bin').read_bytes()[offset:offset+1160]
    require(sha256(src).hexdigest() == r['source_body_sha256'] and
            sha256(bodies[JOIN]).hexdigest() == r['target_body_sha256'], 'census')
    diff = {i for i, (a, b) in enumerate(zip(src, bodies[JOIN])) if a != b}
    mask = set()
    seq = decode(bodies[JOIN], JOIN)
    for field in r['relocations']:
        off, kind = field['offset'], field['kind']
        ins, = [i for i in seq if i.address + i.size == JOIN + off + 4]
        require(field['width'] == 4 and field['addend'] == -4 and
                (ins.imm_size if kind == 4 else ins.disp_size) == 4, 'field')
        dest = ins.operands[0].imm if kind == 4 else rip(ins)
        print('field', off, kind, ins.mnemonic, hex(dest), 'relative', hex(rel[dest]) if kind != 4 else '-')
        mask.update(range(off, off+4))
    require(len(mask) == 32 and len(diff) == 26 and not diff-mask, 'comparison')
    print('check_label raw differences', sorted(diff), 'outside fields', len(diff-mask))
    for addr, reason in [(0x2ea1285, 'guard count'), (0x2ea1461, 'mask')]:
        altered = bytearray(bodies[BIDI])
        altered[addr-BIDI] ^= 1
        try:
            predicates({**bodies, BIDI: bytes(altered)})
        except ValueError as error:
            require(str(error) == reason, str(error))
            print('rejected xor 1', hex(addr), reason)
        else:
            raise ValueError('accepted corruption')


if __name__ == '__main__':
    main()
