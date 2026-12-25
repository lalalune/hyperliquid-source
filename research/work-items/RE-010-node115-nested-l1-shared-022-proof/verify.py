"""Static Linux x86-64 #115 comparison. Run from repository root."""
import hashlib
import platform
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

BASE = 0x421b150
ENTRY = 0x3c48b40
SCAN = 0x3d2a6b0
PACKET = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def bodies(elf):
    dwarf = elf.get_dwarf_info()
    frame = dwarf.eh_frame_sec
    cfi = CallFrameInfo(frame.stream, frame.size, frame.address, dwarf.structs,
                        for_eh_frame=True)
    text = elf.get_section_by_name('.text')
    result = {}
    for va, end, record in [(ENTRY, 0x3c49212, 0x1244670),
                            (BASE, 0x421b192, 0xe8af7c),
                            (SCAN, 0x3d2a72a, 0xe5959c)]:
        fde = cfi._parse_entry_at(record - frame.address)
        require((fde['initial_location'], fde['address_range']) == (va, end-va), 'FDE')
        elf.stream.seek(text['sh_offset'] + va - text['sh_addr'])
        result[va] = elf.stream.read(end-va)
        print(f'FDE {record:#x} [{va:#x},{end:#x}) {end-va} bytes')
    return result


def bindings(elf):
    rela = elf.get_section_by_name('.rela.dyn')
    symbols = elf.get_section(rela['sh_link'])
    wanted = {0x64e9668: BASE, 0x64df480: 0x6355830, 0x64df498: 0x141e264,
              0x64df4a0: 0x635de30, 0x64df9f8: 'bcmp'}
    data = rela.data()
    for slot, info, addend in struct.iter_unpack('<QQq', data):
        if slot not in wanted:
            continue
        value = wanted.pop(slot)
        if isinstance(value, str):
            require(info & 0xffffffff == 6 and addend == 0 and
                    symbols.get_symbol(info >> 32).name == value, 'GLOB_DAT')
        else:
            require(info == 8 and addend == value, 'RELATIVE')
        print(f'{slot:#x} ->', value if isinstance(value, str) else hex(value))
    require(not wanted, 'missing slots')


def compare(target):
    obj = Path('work/022-first.o')
    subprocess.run(['rustc', '+1.95.0', '--crate-type', 'lib', '-O', '--emit=obj',
                    PACKET/'first.rs', '-o', obj], check=True)
    with obj.open('rb') as stream:
        elf = ELFFile(stream)
        probe = elf.get_section_by_name('.text.standard_name_probe').data()
        print('standard probe', len(probe), probe.hex())
        section = '.text.first_token_name'
        raw = elf.get_section_by_name(section).data()
        reloc = elf.get_section_by_name('.rela'+section)
        syms = elf.get_section(reloc['sh_link'])
        placed = bytearray(raw)
        expected = {'allocate_bytes': (11, 0x64df480), 'allocation_failed': (62, 0x64df498)}
        for r in reloc.iter_relocations():
            name = syms.get_symbol(r['r_info_sym']).name
            offset, slot = expected.pop(name)
            require((r['r_offset'], r['r_info_type'], r['r_addend']) == (offset, 9, -4),
                    'GOTPCREL')
            struct.pack_into('<i', placed, offset, slot - 4 - (BASE + offset))
            print(f'{name} GOTPCREL +{offset} slot={slot:#x} A=-4')
        require(not expected and len(raw) == len(target), 'object extent')
    print('target', target.hex())
    print('raw   ', raw.hex())
    print('placed', placed.hex())
    require(placed == target, 'constructor mismatch')
    print('raw equal', sum(a == b for a, b in zip(raw, target)), 'placed equal', len(target))
    return placed


def check_route(code, log=False):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(code, ENTRY)}
    require(sum(i.size for i in ins.values()) == len(code), 'decode')
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].imm in ins, 'branch boundary')

    def block(pc, expected):
        for item in expected.split('; '):
            i = ins[pc]
            actual = i.mnemonic + ' ' + i.op_str
            if i.mnemonic in ('call', 'lea') and 'rip' in i.op_str:
                actual = actual.split('[')[0].replace('qword ptr ', '') + hex(pc+i.size+i.disp)
            require(actual == item, f'{pc:#x} expected {item}, got {actual}')
            if log:
                print(f'{pc:x} {actual}')
            pc += i.size
        return pc

    block(0x3c48b68, 'movdqu xmm2, xmmword ptr [rdx + 0x28]; movdqu xmm0, xmmword ptr [rdx]; '
          'movdqu xmm1, xmmword ptr [rdx + 0x10]; movdqa xmmword ptr [rsp + 0x20], xmm1; '
          'movdqa xmmword ptr [rsp + 0x10], xmm0')
    block(0x3c48be8, 'mov r14, rsi')
    block(0x3c48c4c, 'mov rsi, qword ptr [r14 + 0x28]; test rsi, rsi; je 0x3c48ca0; '
          'movzx eax, byte ptr [rsp + 0x28]; cmp al, 5; jbe 0x3c48c7b')
    block(0x3c48c7b, 'add al, 5; cmp byte ptr [rsp + 0x29], al; jae 0x3c48ca0')
    block(0x3c48ca0, 'mov rax, qword ptr [rsp + 0x18]; mov rdx, qword ptr [rsp + 0x20]; '
          'cmp rdx, 4; jne 0x3c48cdb; cmp dword ptr [rax], 0x45505948; sete cl; '
          'test cl, bpl; je 0x3c48cdd')
    block(0x3c48cdb, 'xor ecx, ecx; add r12, 0x5d; test rsi, rsi; je 0x3c48d1f; '
          'cmp rsi, 1; jne 0x3c48db1; cmp rdx, 4; jne 0x3c48d02; '
          'cmp dword ptr [rax], 0x52525550; je 0x3c48ec1')
    end = block(0x3c48d1f, 'lea rdi, [rsp + 0xa0]; call 0x64e9668; '
                'mov rsi, qword ptr [rsp + 0xa0]; mov rax, qword ptr [rsp + 0xa8]; '
                'cmp byte ptr [rsp + 0x28], 8; jne 0x3c48d84; '
                'cmp byte ptr [rsp + 0x29], 8; jne 0x3c48d84; '
                'mov rdx, qword ptr [rsp + 0xb0]; cmp qword ptr [rsp + 0x20], rdx; '
                'jne 0x3c48d84; mov rdi, qword ptr [rsp + 0x18]; '
                'mov qword ptr [rsp + 8], rsi; mov rsi, rax; mov qword ptr [rsp + 0x30], rax; '
                'call 0x64df9f8; mov rsi, qword ptr [rsp + 8]; test eax, eax; '
                'mov rax, qword ptr [rsp + 0x30]; je 0x3c48eb1')
    require(end == 0x3c48d84, 'failure fallthrough')
    for start, dest in [(end, 0x3c48d94), (0x3c48eb1, 0x3c48ec1)]:
        require(block(start, f'test rsi, rsi; je {dest:#x}; mov rdi, rax; xor edx, edx; '
                      'call 0x64df4a0') == dest, 'cleanup join')
    for start, addr, size in [(0x3c48d94, 0x7bc0d9, 22), (0x3c48d02, 0x7bc0ef, 23)]:
        block(start, f'mov word ptr [rbx], 0xee; lea rax, {addr:#x}; '
              f'mov qword ptr [rbx + 8], rax; mov qword ptr [rbx + 0x10], {size:#x}; '
              'jmp 0x3c48f44')
    block(0x3c48ec1, 'mov rdx, qword ptr [r14 + 0x28]; cmp byte ptr [r14 + 0x358], 0; '
          'jne 0x3c48f23; mov rax, qword ptr [r14 + 0x20]; imul rcx, rdx, 0x158; '
          'add rcx, rax; mov qword ptr [rsp + 0xa0], rax; mov qword ptr [rsp + 0xa8], rcx; '
          'mov rsi, qword ptr [rsp + 0x18]; mov qword ptr [rsp + 8], rdx; '
          'mov rdx, qword ptr [rsp + 0x20]; lea rdi, [rsp + 0xa0]; call 0x3d2a6b0')


def main():
    print('RE-010 #3914 #115', DIGEST)
    print(platform.python_version(), 'capstone', capstone.__version__, 'pyelftools',
          elftools.__version__, subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    with open('artifacts/node/115/hl-node', 'rb') as stream:
        require(hashlib.file_digest(stream, 'sha256').hexdigest() == DIGEST, 'digest')
        elf = ELFFile(stream)
        code = bodies(elf)
        bindings(elf)
        stream.seek(next(elf.address_offsets(0x7bc0d9)))
        require(stream.read(45) == b'unexpected first tokenunexpected second token', 'errors')
    placed = compare(code[BASE])
    check_route(code[ENTRY], True)
    bad = bytearray(code[BASE])
    bad[22] ^= 1
    require(bad != placed, 'accepted corrupted USDC')
    print('rejected changed name at', hex(BASE+22))
    bad = bytearray(code[ENTRY])
    struct.pack_into("<i", bad, 0x3c48d80-ENTRY, 0)  # jump to failure fallthrough
    try:
        check_route(bytes(bad))
    except ValueError as exc:
        print('rejected changed je at 0x3c48d7e:', exc)
    else:
        raise ValueError('accepted redirected success')


if __name__ == '__main__':
    main()
