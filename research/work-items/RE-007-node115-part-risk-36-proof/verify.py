"""Static #115 entry and conditional write checks. Run from repository root."""
import hashlib
from io import BytesIO
from pathlib import Path
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ENTRY = 0x3f17df0
USE = 0x4202c80
COMPARE = 0x38b5600
ENDS = {ENTRY: 0x3f17f19, USE: 0x4202ffc, COMPARE: 0x38b5969,
        0x3711460: 0x3711559, 0x4547310: 0x4547882, 0x3cc7880: 0x3cc7c3f,
        0x3c43150: 0x3c432f4}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def decode(start, body):
    ins = {i.address: i for i in md.disasm(body, start)}
    require(sum(i.size for i in ins.values()) == ENDS[start] - start, hex(start))
    return ins


def paths(ins, addr=ENTRY, calls=(), seen=frozenset()):
    """Enumerate the acyclic entry CFG, treating the terminal panic as a sink."""
    while True:
        require(addr not in seen and ENTRY <= addr < ENDS[ENTRY], "cycle or escape")
        seen = seen | {addr}
        i = ins[addr]
        if i.mnemonic == 'call':
            calls += (addr,)
        if i.mnemonic == 'ret' or addr == 0x3f17f13:
            yield calls
            return
        if i.group(cs.CS_GRP_JUMP):
            dest = i.operands[0].imm
            require(dest in ins, 'entry edge')
            yield from paths(ins, dest, calls, seen)
            if i.mnemonic == 'jmp':
                return
        addr += i.size


def check(ins, addr, *expected, log=True):
    for want in expected:
        i = ins[addr]
        actual = f'{i.mnemonic} {i.op_str}'
        require(actual == want, f'{addr:x} {actual} expected {want}')
        if log:
            print(f'{addr:x} {i.bytes.hex()} {actual}')
        addr += i.size


def gate(ins, log=True):
    check(ins, 0x4202f24, 'mov rdi, r15', 'call 0x3f17df0',
          'cmp byte ptr [rax], 1', 'jne 0x4202f3b',
          'mov rax, qword ptr [r13 + 0x20]', 'mov eax, dword ptr [rax]',
          'mov dword ptr [r12], eax', log=log)
    require(0x4202f3b in ins, 'skip store')


def main():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, 'target digest')
    print('node115', SHA, 'capstone', cs.__version__)
    elf = ELFFile(BytesIO(data))
    text = elf.get_section_by_name('.text')
    base = text['sh_offset'] - text['sh_addr']
    fdes = {r['start']: r['end'] for r in eh_frame_records(data)[1]}
    ins = {}
    for start, end in ENDS.items():
        require(fdes[start] == end and text['sh_addr'] <= start < end <=
                text['sh_addr'] + text['sh_size'], 'FDE')
        body = data[base+start:base+end]
        decoded = decode(start, body)
        print(f'FDE {start:x}..{end:x} bytes={len(body)} insns={len(decoded)}')
        ins.update(decoded)
    slots = [(r['r_info_type'], r['r_addend']) for r in
             elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_offset'] == 0x64e6dc0]
    require(slots == [(8, 0x3c43150)], 'resolver relocation')
    print('RELATIVE 64e6dc0 -> 3c43150')
    check(ins, 0x4202ef0, 'lea r12, [r14 + 0x38]', 'mov edx, dword ptr [r14 + 0x38]',
          'lea r15, [rsp + 0x98]', 'mov rdi, r15', 'call 0x3cc7880',
          'mov rax, qword ptr [r13 + 0x10]', 'mov rcx, qword ptr [r13 + 0x18]',
          'mov qword ptr [rsp + 8], rax', 'mov qword ptr [rsp + 0x10], r12',
          'mov qword ptr [rsp + 0x18], rcx', 'lea rsi, [rsp + 8]')
    gate(ins)
    check(ins, 0x3f17dfe, 'mov r13, qword ptr [rdi + 8]', 'mov r14, qword ptr [rdi + 0x10]',
          'mov rbx, qword ptr [rdi + 0x18]', 'cmp dword ptr [rdi], 1', 'jne 0x3f17e25',
          'test r13, r13', 'je 0x3f17ec1', 'lea rax, [rbx + r13]', 'add rax, 0x38')
    check(ins, 0x3f17e2f, 'mov rax, qword ptr [rsi]', 'mov rcx, qword ptr [rsi + 8]',
          'mov edx, dword ptr [rcx]', 'lea r12, [rsp + 0x10]', 'mov rdi, r12',
          'mov rbp, rsi', 'mov rsi, rax', 'call qword ptr [rip + 0x25cef74]',
          'mov rdi, qword ptr [rbp + 0x10]', 'mov rsi, r12', 'call 0x38b5600',
          'test r13, r13', 'je 0x3f17eaf')
    i = ins[0x3f17e46]
    require(i.address + i.size + i.disp == 0x64e6dc0, 'slot')
    check(ins, 0x3f17e85, 'movzx edx, al', 'lea rdi, [rsp + 0x38]',
          'lea rsi, [rsp + 0x10]', 'call 0x3711460')
    check(ins, 0x3f17eaf, 'movzx ecx, al', 'mov rdi, r14', 'mov rsi, rbx',
          'mov edx, dword ptr [rsp + 0xc]', 'call 0x4547310',
          'cmp rbx, qword ptr [r14 + 0x18]', 'jae 0x3f17f00',
          'add rbx, qword ptr [r14 + 0x10]', 'mov rax, qword ptr [r14]',
          'mov rcx, qword ptr [r14 + 8]', 'xor edx, edx', 'cmp rbx, rax',
          'cmovae rdx, rax', 'sub rbx, rdx', 'lea rax, [rcx + rbx*8]', 'add rax, 4')
    check(ins, 0x4547853, 'mov dword ptr [rdx + r14*8], r8d', 'mov byte ptr [rax + 4], cl')
    check(ins, 0x3711501, 'mov dword ptr [rax + rcx*4 + 8], edx',
          'mov byte ptr [rax + rcx + 0x38], bpl')
    for addr, dest in [(0x38b5831, 0x37c1b60), (0x38b58fe, 0x37c0890),
                       (0x38b5920, 0x37c0bf0), (0x38b594a, 0x37c0de0)]:
        check(ins, addr, f'call {dest:#x}')
    check(ins, 0x38b5907, 'mov al, 2')
    check(ins, 0x38b592d, 'xor eax, eax')
    check(ins, 0x38b5951, 'mov al, 1', 'test cl, cl', 'jne 0x38b5907')
    prefix = (0x3f17e46, 0x3f17e53)
    routes = list(paths(ins))
    expected = [(), prefix + (0x3f17e92,), prefix + (0x3f17ebc,)]
    require(sorted(routes) == sorted(expected + [r + (0x3f17f13,) for r in expected]
                                     + [(), expected[1]]), 'entry routes')
    print('entry paths', [[hex(a) for a in p] for p in routes])
    bad = bytearray(data[base+USE:base+ENDS[USE]])
    bad[0x4202f2f - USE] ^= 1  # JNE -> JE, same width and valid destination
    try:
        gate(decode(USE, bad), False)
    except ValueError as error:
        require('4202f2f je ' in str(error), 'wrong rejection')
        print('rejected', error)
    else:
        raise ValueError('accepted inverted store branch')


if __name__ == '__main__':
    main()
