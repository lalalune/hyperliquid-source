"""Static, conditional DBImpl dispatch proof for RE-009 #3910."""
import hashlib
import io
import struct
from pathlib import Path

import capstone
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# .eh_frame record VAs, located via work/index/node-115-fde.tsv
FRAMES = {
    0x169b590: (0x106a560, 416), 0x16971b0: (0x1069fac, 502),
    0x5d34640: (0x13d74e8, 178), 0x5d2fb80: (0xfecbec, 211),
    0x5d48510: (0xfef260, 12), 0x5d63c00: (0x13da918, 535),
    0x5eee790: (0x13ea998, 599),
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def verify(image, log):
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name('.text')
    eh = elf.get_section_by_name('.eh_frame')
    frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh['sh_addr'],
                           DWARFStructs(True, 32, 8), for_eh_frame=True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {}
    for start, (record, length) in FRAMES.items():
        fde = frames._parse_entry_at(record - eh['sh_addr'])
        require((fde['initial_location'], fde['address_range']) == (start, length), 'FDE')
        off = text['sh_offset'] + start - text['sh_addr']
        body = image[off:off + length]
        decoded = list(md.disasm(body, start))
        require(sum(i.size for i in decoded) == length, 'incomplete decode')
        ins.update((i.address, i) for i in decoded)
        log(f'FDE {record:#x} {start:#x}+{length} sha256={hashlib.sha256(body).hexdigest()}')

    rela = elf.get_section_by_name('.rela.dyn')
    rel = {}
    for n, (addr, info, addend) in enumerate(struct.iter_unpack('<QQq', rela.data())):
        if info == 8:
            rel[addr] = (addend, rela['sh_offset'] + 24*n + 16)

    def ptr(slot):
        target = rel[slot][0]
        log(f'RELATIVE {slot:#x} -> {target:#x}')
        return target

    def rip(pc):
        i = ins[pc]
        require(i.operands[-1].mem.base == capstone.x86.X86_REG_RIP, 'RIP operand')
        return ptr(pc + i.size + i.disp)

    def path(pc, expected):
        # Consecutive instructions. Branch operands below are absolute ELF VAs.
        for want in expected.split('|'):
            i = ins[pc]
            got = (i.mnemonic + ' ' + i.op_str).strip()
            require(got == want, f'{pc:#x} expected {want}, got {got}')
            log(f'{pc:#x} {i.bytes.hex()} {got}')
            pc += i.size

    plt = elf.get_section_by_name('.plt')
    symbols = elf.get_section_by_name('.dynsym')
    imports = {r['r_offset']: symbols.get_symbol(r['r_info_sym']).name
               for r in elf.get_section_by_name('.rela.plt').iter_relocations()}
    for pc, name in [(0x63f0a80, 'strlen'), (0x63f0da0, 'strdup'),
                     (0x63f0db0, '_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv')]:
        off = pc - plt['sh_addr']
        stub = next(md.disasm(plt.data()[off:off+6], pc))
        require(stub.mnemonic == 'jmp' and stub.operands[0].mem.base == capstone.x86.X86_REG_RIP
                and imports[pc+stub.size+stub.disp] == name, 'PLT binding')
        log(f'PLT {pc:#x} {name}')

    path(0x169b68a, 'call 0x16971b0')
    path(0x16971bd, 'mov r14, rcx|mov rbx, rdi|lea rdi, [rsp + 0x38]|'
         'call qword ptr [rip + 0x4e4852a]|xor eax, eax|cmp rax, qword ptr [rsp + 0x38]|'
         'jno 0x169727c|mov r15, qword ptr [rsp + 0x40]|mov r12, qword ptr [rsp + 0x48]')
    path(0x16971e5, 'mov rax, qword ptr [r14]|mov rdi, qword ptr [rax + 0x30]|'
         'mov rsi, r15|call qword ptr [rip + 0x4e4aef3]|mov r14, rax')
    require(rip(0x16971ef) == 0x5d34640, 'C binding')
    path(0x5d3464c, 'mov rbx, qword ptr [rdi]')
    path(0x5d34669, 'mov rax, qword ptr [rbx]|mov qword ptr [rsp + 0x10], rdx|'
         'mov qword ptr [rsp + 0x18], 0|mov r12, qword ptr [rax + 0x1c8]|'
         'mov qword ptr [rsp], rsi|xor eax, eax|test rsi, rsi|je 0x5d34694|'
         'mov rdi, rsi|call 0x63f0a80|lea rbp, [rsp + 0x10]|'
         'mov qword ptr [rsp + 8], rax|mov rsi, rsp|mov rdi, rbx|mov rdx, rbp|'
         'call r12|xor ebx, ebx|test al, al|je 0x5d346bd|'
         'mov rdi, qword ptr [rsp + 0x10]|call 0x63f0da0|mov rbx, rax')
    vt = 0x64c9368
    ro = elf.get_section_by_name('.rodata')
    data = elf.get_section_by_name('.data.rel.ro')
    require(data.data()[vt-16-data['sh_addr']:vt-8-data['sh_addr']] == bytes(8), 'offset to top')
    ti = ptr(vt-8)
    for obj, name in [(ti, b'N7rocksdb6DBImplE'), (ptr(ti+16), b'N7rocksdb2DBE')]:
        off = ptr(obj+8) - ro['sh_addr']
        require(ro.data()[off:off+len(name)+1] == name+b'\0', 'RTTI')
        log(f'{obj:#x} {name.decode()}')
    require(ptr(vt+0x1c8) == 0x5d2fb80, 'two argument slot')
    path(0x5d2fb80, 'endbr64|push r13|push r12|mov r12, rdx|push rbp|mov rbp, rsi|'
         'push rbx|mov rbx, rdi|sub rsp, 8|mov rax, qword ptr [rdi]|'
         'mov r13, qword ptr [rax + 0x1c0]|call qword ptr [rax + 0x3e8]|'
         'cmp r13, qword ptr [rip + 0x7bd5a2]|mov rsi, rax|jne 0x5d2fc28')
    require(ptr(vt+0x3e8) == 0x5d48510, 'family slot')
    path(0x5d48510, 'endbr64|mov rax, qword ptr [rdi + 0x740]|ret')
    method = ptr(vt+0x1c0)
    guard = rip(0x5d2fba7)
    require(method != guard, 'guard equality redirects DBImpl')
    require((method, guard) == (0x5d63c00, 0x5d32870), 'method pair')
    path(0x5d2fc28, 'add rsp, 8|mov rcx, r12|mov rdx, rbp|mov rdi, rbx|mov rax, r13|'
         'pop rbx|pop rbp|pop r12|pop r13|jmp rax')
    path(method, 'endbr64|push r14|mov r14, rdx|push r13|mov r13, rdi|mov rdi, rdx|'
         'push r12|mov r12, rsi|push rbp|mov rbp, rcx|push rbx|sub rsp, 0x40|'
         'mov rax, qword ptr fs:[0x28]|mov qword ptr [rsp + 0x38], rax|xor eax, eax|'
         'call 0x5eee790|mov qword ptr [rbp + 8], 0|mov rdi, r12|mov rbx, rax|'
         'mov rax, qword ptr [rbp]|mov byte ptr [rax], 0|mov rax, qword ptr [r12]|'
         'call qword ptr [rax + 0x30]|test rbx, rbx|je 0x5d63cf8')
    path(0x5d63cf8, 'xor ebx, ebx|jmp 0x5d63ccf')
    path(0x5d63ccf, 'mov rax, qword ptr [rsp + 0x38]|sub rax, qword ptr fs:[0x28]|'
         'jne 0x5d63dfa|add rsp, 0x40|mov eax, ebx|pop rbx|pop rbp|pop r12|pop r13|pop r14|ret')
    path(0x5d346bd, 'mov rdi, rbp|call 0x63f0db0|mov rax, qword ptr [rsp + 0x38]|'
         'sub rax, qword ptr fs:[0x28]|jne 0x5d346e1|add rsp, 0x40|mov rax, rbx|'
         'pop rbx|pop rbp|pop r12|ret')
    path(0x16971f8, 'mov byte ptr [r15], 0|test r12, r12|je 0x169720f|'
         'mov rdi, r15|mov rsi, r12|xor edx, edx|call qword ptr [rip + 0x4e48291]')
    path(0x169720f, 'test r14, r14|je 0x16972ef')
    path(0x16972ef, 'movabs rax, 0x8000000000000000|mov qword ptr [rbx + 8], rax|'
         'mov qword ptr [rbx], 0|jmp 0x1697366')
    return rel[vt+0x1c0][1], text['sh_offset'] + 0x5d2fbb1 - text['sh_addr']


def main():
    image = bytearray((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    require(hashlib.sha256(image).hexdigest() == SHA, 'target identity')
    print('RE-009 #3910 node #115', SHA)
    slot, branch = verify(image, print)
    for offset, replacement, reason in [
        (slot, struct.pack('<Q', 0x5d32870), 'guard equality redirects DBImpl'),
        (branch, b'\x74', '0x5d2fbb1 expected jne 0x5d2fc28, got je 0x5d2fc28'),
    ]:
        original = image[offset:offset+len(replacement)]
        image[offset:offset+len(replacement)] = replacement
        try:
            verify(image, lambda _: None)
        except ValueError as error:
            require(str(error) == reason, str(error))
            print(f'REJECT file+{offset:#x} {original.hex()}->{replacement.hex()} {error}')
        else:
            raise ValueError('accepted corrupt input')
        image[offset:offset+len(original)] = original
    print('PASS conditional DBImpl property dispatch and null metadata return')


if __name__ == '__main__':
    main()
