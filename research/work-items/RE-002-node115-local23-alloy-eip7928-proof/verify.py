"""Static #115 EIP-7928 Header consumer proof. Run from the checkout root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RSP, X86_REG_RIP
from elftools.elf.elffile import ELFFile


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def pinned(path, digest):
    data = Path(path).read_bytes()
    check(sha256(data).hexdigest() == digest, path)
    print(digest, path)
    return data


node = pinned('artifacts/node/115/hl-node',
              'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
vendor = 'src/node115-db/vendor/'
bal = vendor + 'alloy-eip7928-0.4.13/'
manifest = pinned(bal + 'Cargo.toml',
                  'ab3a2561726f816e39a702217165e29215bf587e9091f562b9357b3d2332dc99')
lib = pinned(bal + 'src/block_access_list.rs',
             '02e2ccb3de003bbb9d632362beda0ad381f2509f225a294f47e5078ba6368d4f')
constants = pinned(bal + 'src/constants.rs',
                   'eae2121d07d04b9c0e3212582b3482cc6d0f495b130deb0079c7c0deb5fba1d9')
header = pinned(vendor + 'alloy-consensus-2.1.1/src/block/header.rs',
                '7ed071517bab1620f09e4040f7faa37e90aa849d0e51a3fa0c91ecf2cf1ad70a')
check(b'name = "alloy-eip7928"\nversion = "0.4.13"' in manifest, 'vendor')
check(b'if self.0.is_empty() {\n                return crate::constants::EMPTY_BLOCK_ACCESS_LIST_HASH;' in lib,
      'empty list')
empty = re.search(rb'EMPTY_BLOCK_ACCESS_LIST_HASH: B256 =\s+b256!\("(0x[0-9a-f]{64})"', constants)[1]
check(empty in header, 'empty-list documentation')
fields = re.findall(rb'^    pub (\w+): (.*),$', header.split(b'pub struct Header {', 1)[1].split(b'\n}', 1)[0], re.M)
check(len(fields) == 23 and fields[21] == (b'block_access_list_hash', b'Option<B256>'), 'field')
key = b'blockAccessListHash'
check(b'serde(default, skip_serializing_if = "Option::is_none"))]\n    pub block_access_list_hash:' in header,
      'optional field')
print('source only: field[21]/23 Option<B256>, empty list', empty.decode())

elf = ELFFile(BytesIO(node))
check(elf['e_machine'] == 'EM_X86_64', 'machine')
text = elf.get_section_by_name('.text')
ro = elf.get_section_by_name('.rodata')
eh = elf.get_section_by_name('.eh_frame')
rela = elf.get_section_by_name('.rela.dyn')
dyn = elf.get_section_by_name('.dynsym')
rel = {a: (i, t) for a, i, t in struct.iter_unpack('<QQq', rela.data())}


def read(section, va, size):
    off = va - section['sh_addr']
    check(0 <= off <= section['sh_size'] - size, section.name)
    pos = section['sh_offset'] + off
    return node[pos:pos + size]


cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
ins = {}
for fde, start, end in [(0x109d05c, 0x1a9ef20, 0x1aa3c27),
                        (0xdd942c, 0x34a2ea0, 0x34a3161),
                        (0xcf6fc4, 0x22a6060, 0x22a615a),
                        (0x10c2a30, 0x1e7a3e0, 0x1e7eb37)]:
    cie = fde + 4 - struct.unpack('<I', read(eh, fde + 4, 4))[0]
    encoding = {0xca6ed8: 16, 0x103d604: 24}[cie]
    check(read(eh, cie + encoding, 1) == bytes([0x1b]), 'pcrel sdata4')
    delta, size = struct.unpack('<iI', read(eh, fde + 8, 8))
    check(fde + 8 + delta == start and start + size == end, 'FDE')
    body = read(text, start, size)
    ins.update((i.address, i) for i in cs.disasm(body, start))
    print(f'fde {fde:#x} [{start:#x},{end:#x}) {size}B {sha256(body).hexdigest()}')


def sequence(pc, *expected):
    for line in expected:
        i = ins[pc]
        check(i.mnemonic + ' ' + i.op_str == line, hex(pc))
        pc += i.size
    return pc


def rip(pc):
    i = ins[pc]
    check(i.operands[-1].mem.base == X86_REG_RIP, hex(pc))
    return pc + i.size + i.disp


sequence(0x1a9fc12, 'movzx ecx, byte ptr [rdx]', 'inc rdx', 'mov qword ptr [r14 + 0x10], rdx',
         'mov qword ptr [r14 + 0x18], rax', 'test cl, cl', 'js 0x1a9fc28', 'xor edx, edx', 'jmp 0x1a9fc73')
sequence(0x1a9fc73, 'movzx edx, dl', 'movzx ecx, cl', 'lea rdi, [rsp + 0x1e0]', 'mov rsi, r14')
slot = rip(0x1a9fc84)
check(ins[0x1a9fc84].mnemonic == 'call' and rel[slot] == (8, 0x34a2ea0), 'key reader')
sequence(0x34a2ea1, 'movzx r8d, dl', 'lea eax, [r8 - 0xc0]', 'cmp eax, 0x20', 'ja 0x34a2ef8')
sequence(0x34a2ef8, 'test r8d, r8d', 'jne 0x34a2f16', 'movzx eax, cl', 'cmp cl, 0x17',
         'mov ecx, 0x17', 'cmovb ecx, eax', 'mov byte ptr [rdi + 1], cl', 'mov byte ptr [rdi], 9')
sequence(0x1a9fc8a, 'movzx eax, byte ptr [rsp + 0x1e0]', 'cmp al, 9', 'jne 0x1aa1a00',
         'movzx eax, byte ptr [rsp + 0x1e1]', 'movsxd rax, dword ptr [r15 + rax*4]', 'add rax, r15', 'jmp rax')
base = rip(0x1a9f07e)
check(ins[0x1a9f07e].op_str.startswith('r15,'), 'table register')
table = read(ro, base, 24 * 4)
print(f'fixint 21: call 0x1a9fc84 -> RELATIVE {slot:#x} -> 0x34a2ea0, tag 9, table {base:#x}')


def bind(data):
    arm = base + struct.unpack_from('<i', data, 21 * 4)[0]
    branch = ins[arm + ins[arm].size]
    check(branch.mnemonic == 'jne', 'duplicate branch')
    label = rip(branch.operands[0].imm)
    check(read(ro, label, len(key)) == key, 'wrong duplicate field')
    check(arm == 0x1aa056a, 'wrong arm')
    return arm


arm = bind(table)
print('slots 20..22', table[80:92].hex(), *(hex(base + x) for x in struct.unpack('<3i', table[80:92])))
sequence(0x1a9f164, 'mov al, 2', 'mov dword ptr [rsp + 0x70], eax')
sequence(arm, 'cmp byte ptr [rsp + 0x70], 2', 'jne 0x1aa2374', 'lea rdi, [rsp + 0x4e0]',
         'mov rsi, r14', 'call 0x22a6060', 'cmp byte ptr [rsp + 0x4e0], 1', 'je 0x1aa13da',
         'movzx eax, byte ptr [rsp + 0x4e1]', 'mov dword ptr [rsp + 0x70], eax')
for pc, length_pc, length, fmt, call, target in [
        (0x1aa2374, 0x1aa2383, '0x1e8', 0x1aa23b1, 0x1aa23c8, '0x18be120'),
        (0x1e7ccc9, 0x1e7ccd8, '0x948', 0x1e7cd06, 0x1e7cd15, '0x2e31fb0')]:
    sequence(length_pc, f'mov qword ptr [rsp + {length}], 0x13')
    sequence(call, 'call ' + target)
    check(read(ro, rip(pc), 19) == key and read(ro, rip(fmt), 22) == b'\x11duplicate field `\xc0\x01`\0', 'diagnostic')
    print(f'{pc:#x} key {rip(pc):#x}/19 {key.decode()} duplicate format {rip(fmt):#x} call {target}')
sequence(0x1e7a4d8, 'mov r13b, 2')
sequence(0x1e7ac0d, 'cmp r13b, 2', 'jne 0x1e7ccc9')
sequence(0x1e7d771, 'cmp r13b, 2', 'jne 0x1e7d77c', 'xor r13d, r13d')
sequence(0x22a60e4, 'cmp al, 0xc0', 'jb 0x22a60fc', 'mov edx, eax', 'cmp al, 0xc0',
         'jne 0x22a60fc', 'mov word ptr [rbx], 0')
sequence(0x22a610c, 'call 0x1b09800', 'cmp byte ptr [rsp + 8], 1', 'jne 0x22a6137')
sequence(0x22a6137, 'movups xmm0, xmmword ptr [rsp + 9]', 'movups xmm1, xmmword ptr [rsp + 0x19]',
         'movups xmmword ptr [rbx + 0x12], xmm1', 'movups xmmword ptr [rbx + 2], xmm0',
         'mov byte ptr [rbx + 1], 1', 'xor eax, eax', 'mov byte ptr [rbx], al')
sequence(0x1aa0600, 'jmp 0x1a9fbe1')
sequence(0x1aa29c1, 'cmp byte ptr [rsp + 0x70], 2', 'jne 0x1aa29d2',
         'mov dword ptr [rsp + 0x70], 0', 'jmp 0x1aa29f4')
print('tag rsp+0x70 / r13b: unseen 2 -> default 0; 0xc0 -> 00 00; value -> 00 01 + 32; repeated -> duplicate')

# Propagate byte origins through the selected straight-line copy blocks only.
# RAX initially addresses the helper payload. AL, AX and EAX share its low bytes.
def trace_payload(data):
    stack = {0x4e2 + n: n for n in range(32)}
    stack[0x70] = 'tag'
    for start, stop in [(0x1aa05a7, 0x1aa0600), (0x1aa29d2, 0x1aa29f4), (0x1aa2e27, 0x1aa2e74)]:
        regs = {}
        for i in cs.disasm(data[start - arm:stop - arm], start):
            check(i.mnemonic in ('mov', 'movzx', 'movaps', 'movups', 'movdqu', 'movdqa'), 'copy opcode')
            dst, src = i.operands
            if src.type == X86_OP_MEM and dst.type == X86_OP_REG:
                base_reg = i.reg_name(src.mem.base)
                check(base_reg == 'rsp' or (base_reg == 'rax' and i.address in (0x1aa05a7, 0x1aa05b2)),
                      'load base')
                addr = src.mem.disp + (0 if base_reg == 'rsp' else 0x4e2)
                reg = i.reg_name(dst.reg)
                regs['rax' if reg == 'eax' else reg] = [stack.get(addr + n) for n in range(src.size)]
            else:
                check(dst.type == X86_OP_MEM and dst.mem.base == X86_REG_RSP and src.type == X86_OP_REG,
                      'store operands')
                reg = i.reg_name(src.reg)
                origins = regs['rax' if reg in ('al', 'ax') else reg]
                for n in range(dst.size):
                    stack[dst.mem.disp + n] = origins[n]
    check([stack.get(0xbbf + n) for n in range(33)] == ['tag', *range(32)], 'payload order')


sequence(0x1aa059f, 'lea rax, [rsp + 0x4e2]')
sequence(0x1aa1275, 'lea rsi, [rsp + 0x8e0]', 'mov edx, 0x300', 'mov rdi, rbx')
copy_slot = rip(0x1aa1285)
info, addend = rel[copy_slot]
check(ins[0x1aa1285].mnemonic == 'call' and info & 0xffffffff == 6 and addend == 0
      and dyn.get_symbol(info >> 32).name == 'memcpy', 'output copy')
blocks = bytearray(read(text, arm, 0x1aa2e74 - arm))
trace_payload(blocks)
print(f'GLOB_DAT {copy_slot:#x} memcpy rsp+0x8e0 size 0x300; +0x2df tag, +0x2e0..+0x2ff origins 0..31')
bad = bytearray(table)
bad[84:88] = table[80:84]
check(read(ro, rip(0x1aa2084), 12) == b'requestsHash', 'neighbor')
try:
    bind(bad)
except ValueError as error:
    check(str(error) == 'wrong duplicate field', 'unexpected rejection')
    print('control slot 21 -> 20 (requestsHash): rejected,', error)
else:
    raise ValueError('accepted swapped field')
# Move the final two-byte store one byte earlier, preserving its width and opcode.
last = ins[0x1aa2e6c]
check(last.disp == 0xbde, 'last store')
blocks[last.address - arm + last.disp_offset] -= 1
try:
    trace_payload(blocks)
except ValueError as error:
    check(str(error) == 'payload order', 'unexpected rejection')
    print('control final word rsp+0xbde -> rsp+0xbdd: rejected,', error)
else:
    raise ValueError('accepted shifted payload')
print('PASS #115 static Header consumer only')
