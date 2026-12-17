"""Static node 115 pair decoder path. Run from repository root."""
import hashlib
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = Path('artifacts/node/115/hl-node')
# (VA, .eh_frame record VA) in order: caller, first reader, nonce, provider
ROWS = [
    [(0x1b27f60, 0x109f6bc), (0x1a03ff0, 0x109a224),
     (0x2923c30, 0x11596c8), (0x17ca720, 0x10854f8)],
    [(0x4bbfaa0, 0x12e7308), (0x4981a70, 0x12dd150),
     (0x5b07c50, 0x13b2eac), (0x47c1ba0, 0x12ca78c)],
]
MATCHED = {
    0x2923c30: '8afdb14996738fad76d2015b740adca081cec3ca61e6436df3c2a698280678fe',
    0x5b07c50: '67f9cfc0bd7353f250df14e2053f344422783ad9f38874937b62b96d8db8f06e',
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(blob, base):
    ins = {i.address: i for i in MD.disasm(blob, base)}
    check(sum(i.size for i in ins.values()) == len(blob), 'incomplete decode')
    return ins


def path(ins, base, first, nonce):
    # Follow uncached fixarray(2), first tag 9, nonce tag 0, no overflow.
    # Addresses below are labels from copy A, rebased for copy B.
    delta = base - 0x1b27f60
    taken = {0x1b27fa3, 0x1b27fbc, 0x1b2849a, 0x1b28993}
    pc = base
    trace = {}
    while True:
        check(pc in ins and pc not in trace, 'invalid CFG edge')
        i = ins[pc]
        label = pc - delta
        trace[label] = i
        if i.mnemonic == 'ret':
            break
        pc += i.size
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].type == X86_OP_IMM and i.operands[0].imm in ins,
                  'branch boundary')
            if i.mnemonic == 'jmp' or label in taken:
                pc = i.operands[0].imm
    calls = [(a, i.op_str) for a, i in trace.items() if i.mnemonic == 'call']
    check(calls == [(0x1b28174, hex(first)), (0x1b28465, hex(nonce))], 'callee')
    expected = {
        0x1b27f92: 'movzx eax, byte ptr [r8]', 0x1b27fba: 'cmp al, 0x90',
        0x1b27fc8: 'cmp al, 0xa0', 0x1b27fcc: 'and al, 0xf',
        0x1b27fce: 'mov r8d, eax', 0x1b280ee: 'movzx ebp, r8b',
        0x1b2810c: 'mov qword ptr [rsp + 0x68], rdi',
        0x1b2813b: 'lea rax, [rsp + 0x130]',
        0x1b28143: 'mov qword ptr [rsp + 0xd8], rax',
        0x1b2814b: 'mov qword ptr [rsp + 0xe0], 0x14',
        0x1b2815f: 'lea rdx, [rsp + 0xd0]',
        0x1b28167: 'mov qword ptr [rsp + 0x148], rsi',
        0x1b28181: 'cmp al, 9', 0x1b28420: 'cmp al, 9',
        0x1b28422: 'mov r8, qword ptr [rsp + 0x148]',
        0x1b2843f: 'cmp ebp, 1', 0x1b2845a: 'lea rdi, [rsp + 0xa0]',
        0x1b28462: 'mov rsi, r8', 0x1b28492: 'cmp byte ptr [rsp + 0xa0], 0',
        0x1b286eb: 'neg rax', 0x1b28839: 'cmp ebp, 2',
        0x1b28842: 'lea rdx, [rsp + 0xf8]',
        0x1b28986: 'mov rdi, qword ptr [rsp + 0x68]',
        0x1b286d3: 'mov rax, rdi', 0x1b286e7: 'ret',
    }
    for a, expected_text in expected.items():
        i = trace[a]
        check((i.mnemonic + ' ' + i.op_str).strip() == expected_text, hex(a))
    for a, op, dest in [(0x1b28183, 'jne', 0x1b28365), (0x1b2842a, 'jne', 0x1b284c1),
                        (0x1b28442, 'je', 0x1b28afc), (0x1b2849a, 'je', 0x1b286e8),
                        (0x1b28708, 'jo', 0x1b28afc), (0x1b2883c, 'jne', 0x1b28946)]:
        check(trace[a].mnemonic == op and trace[a].op_str == hex(dest + delta), 'guard')
    return trace


def flow(trace):
    # Track byte origins, not values. Memory coordinates are relative to
    # post-prologue RSP, with a separate synthetic base for caller output.
    mem = {}
    out = 0x1000
    aliases = {}
    for names in ('rax eax ax al', 'rbx ebx bx bl', 'rcx ecx cx cl',
                  'rdx edx dx dl', 'rsi esi si sil', 'rdi edi di dil'):
        for name in names.split():
            aliases[name] = names.split()[0]
    for n in range(8, 16):
        for suffix in ('', 'd', 'w', 'b'):
            aliases[f'r{n}{suffix}'] = f'r{n}'

    def key(op):
        if op.type == X86_OP_REG:
            name = MD.reg_name(op.reg)
            return aliases.get(name, name), 0
        check(op.type == X86_OP_MEM and not op.mem.index, 'address mode')
        return 'm', bases[MD.reg_name(op.mem.base)] + op.mem.disp

    def cells(op):
        name, start = key(op)
        return [(name, start + j) for j in range(op.size)]

    bases = {'rsp': 0, 'rcx': 0x2000}
    first = list(range(20))
    nonce = list(range(100, 132))
    for a, i in trace.items():
        if a == 0x1b28174:
            mem.update({('m', 0x130 + j): v for j, v in enumerate(first)})
            continue
        if a < 0x1b28179 or 0x1b286d3 <= a <= 0x1b286e7:
            continue
        if a == 0x1b28465:
            mem.update({('m', 0xa8 + j): v for j, v in enumerate(nonce)})
            mem = {k: v for k, v in mem.items() if k[0] in
                   ('m', 'rbx', 'r12', 'r13', 'r14', 'r15', 'rbp')}
            continue
        if a == 0x1b28842:
            bases['rdx'] = 0xf8
        if a == 0x1b28986:
            bases['rdi'] = out
        if i.mnemonic in ('mov', 'movzx', 'movss', 'movaps', 'movups', 'shr'):
            dst, src = i.operands
            target = cells(dst)
            if i.mnemonic == 'shr':
                check(src.imm % 8 == 0, 'shift')
                data = [mem.get(k) for k in target][src.imm // 8:]
            elif src.type == X86_OP_IMM:
                data = ['zero' if src.imm == 0 else None] * dst.size
            else:
                data = [mem.get(k) for k in cells(src)]
            mem.update(zip(target, (data + [None] * dst.size)[:dst.size]))
        elif i.mnemonic in ('neg', 'inc'):
            for k in cells(i.operands[0]):
                mem.pop(k, None)
        else:
            check(i.mnemonic in ('lea', 'cmp') or i.group(cs.CS_GRP_JUMP), 'flow opcode')
    result = [mem.get(('m', out + j)) for j in range(64)]
    check(result[:8] == ['zero'] * 8 and result[8:28] == first, 'first field')
    check(result[32:] == nonce, 'nonce field')


def main():
    check(hashlib.sha256(TARGET.read_bytes()).hexdigest() == SHA, 'digest')
    print('node115', SHA, 'capstone', cs.__version__)
    with TARGET.open('rb') as f:
        elf = ELFFile(f)
        dwarf = elf.get_dwarf_info()
        sec = dwarf.eh_frame_sec
        cfi = CallFrameInfo(sec.stream, sec.size, sec.address, dwarf.structs, for_eh_frame=True)

        def read(va, size):
            f.seek(next(elf.address_offsets(va, size)))
            return f.read(size)

        for row in ROWS:
            for (va, record), size in zip(row, (3355, 2078, 353, 3627)):
                entry = cfi._parse_entry_at(record - sec.address)
                check(isinstance(entry, FDE) and entry['initial_location'] == va
                      and entry['address_range'] == size, 'FDE')
                print(f'FDE {record:#x} {va:#x}..{va+size:#x}')
            base, first, nonce, provider = (x[0] for x in row)
            body = read(nonce, 353)
            check(hashlib.sha256(body).hexdigest() == MATCHED[nonce], 'catalogue binding')
            decoder = decode(body, nonce)
            lea = decoder[nonce + 12]
            name = lea.address + lea.size + lea.operands[1].mem.disp
            check(read(name, 10) == b'NonceSetDe' and decoder[nonce + 29].mnemonic == 'call'
                  and decoder[nonce + 29].op_str == hex(provider), 'provider')
            blob = read(base, 3355)
            trace = path(decode(blob, base), base, first, nonce)
            flow(trace)
            print(f'NonceSetDe @{name:#x} provider={provider:#x} path={len(trace)}')
            for label in (0x1b2814b, 0x1b28174, 0x1b2845a, 0x1b28465, 0x1b2849a,
                          0x1b28708, 0x1b2883c, 0x1b288a2, 0x1b28be3, 0x1b28be7):
                i = trace[label]
                print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
            print('out[0:8]=0 [8:28]=first[0:20] [32:64]=nonce[8:40]')
            for label, reason in [(0x1b28465, 'callee'), (0x1b288a2, 'nonce field')]:
                corrupt = bytearray(blob)
                i = trace[label]
                corrupt[i.address - base + (1 if reason == 'callee' else i.disp_offset)] ^= 8
                try:
                    flow(path(decode(bytes(corrupt), base), base, first, nonce))
                except ValueError as exc:
                    check(str(exc) == reason, 'unexpected rejection')
                    print(f'rejected {i.address:#x} {reason}')
                else:
                    raise ValueError('accepted mutation')


if __name__ == '__main__':
    main()
