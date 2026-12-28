"""Static #115 adapter-to-context projection and independent Rust comparison."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3925 part-vaults-02 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Capstone 5.0.7', 'FDE 0x2c3d6a0..0x2c3e8ae', 'FDE 0x44ae320..0x44ae805', 'FDE 0x44ae810..0x44af2e1', 'FDE 0x2bdd3b0..0x2bddab2', 'FDE 0x46dba10..0x46dbb9f', '2c3d6b1 4889d5 mov rbp, rdx', '2c3d6b4 4989f5 mov r13, rsi', '2c3d7b3 4c896c2408 mov qword ptr [rsp + 8], r13', '2c3d94c 48896c2430 mov qword ptr [rsp + 0x30], rbp', '2c3db1c 4c8b6c2408 mov r13, qword ptr [rsp + 8]', '2c3db21 e82aae1700 call 0x2db8950', '2c3db26 488b6c2430 mov rbp, qword ptr [rsp + 0x30]', '2c3db2b 83bc240002000001 cmp dword ptr [rsp + 0x200], 1', '2c3db33 752f jne 0x2c3db64', '2c3db64 4989ef mov r15, rbp', '2c3db67 0fb6ad9a0b0000 movzx ebp, byte ptr [rbp + 0xb9a]', '2c3db6e 418b4768 mov eax, dword ptr [r15 + 0x68]', '2c3db72 89842450020000 mov dword ptr [rsp + 0x250], eax', '2c3db79 498b4760 mov rax, qword ptr [r15 + 0x60]', '2c3db7d 4889842448020000 mov qword ptr [rsp + 0x248], rax', '2c3db85 4983bfd007000000 cmp qword ptr [r15 + 0x7d0], 0', '2c3db8d 0f84030b0000 je 0x2c3e696', '2c3db93 4d8bb7c8070000 mov r14, qword ptr [r15 + 0x7c8]', '2c3db9a 66c78424100300005601 mov word ptr [rsp + 0x310], 0x156', '2c3dba4 488d9c2410030000 lea rbx, [rsp + 0x310]', '2c3dbac 4889df mov rdi, rbx', '2c3dbaf e85c2c8a01 call 0x44e0810', '2c3dbb4 498d8780000000 lea rax, [r15 + 0x80]', '2c3dbbb 498d8f70060000 lea rcx, [r15 + 0x670]', '2c3dbc2 4c89b42410030000 mov qword ptr [rsp + 0x310], r14', '2c3dbca 4889842418030000 mov qword ptr [rsp + 0x318], rax', '2c3dbd2 48898c2420030000 mov qword ptr [rsp + 0x320], rcx', '2c3dbda 8b442450 mov eax, dword ptr [rsp + 0x50]', '2c3dbde 89842490010000 mov dword ptr [rsp + 0x190], eax', '2c3dbe5 0f28442440 movaps xmm0, xmmword ptr [rsp + 0x40]', '2c3dbea 0f29842480010000 movaps xmmword ptr [rsp + 0x180], xmm0', '2c3dbf2 8b842480000000 mov eax, dword ptr [rsp + 0x80]', '2c3dbf9 898424b0010000 mov dword ptr [rsp + 0x1b0], eax', '2c3dc00 660f28442470 movapd xmm0, xmmword ptr [rsp + 0x70]', '2c3dc06 660f298424a0010000 movapd xmmword ptr [rsp + 0x1a0], xmm0', '2c3dc0f 488d842448020000 lea rax, [rsp + 0x248]', '2c3dc17 400fb6d5 movzx edx, bpl', '2c3dc1b 440fb6442418 movzx r8d, byte ptr [rsp + 0x18]', '2c3dc21 488dbc24b0000000 lea rdi, [rsp + 0xb0]', '2c3dc29 488db42480010000 lea rsi, [rsp + 0x180]', '2c3dc31 488d8c24a0010000 lea rcx, [rsp + 0x1a0]', '2c3dc39 4d89e9 mov r9, r13', '2c3dc3c 53 push rbx', '2c3dc3d 50 push rax', '2c3dc3e ff154c9f8a03 call qword ptr [rip + 0x38a9f4c]', '44ae32a 4881ece8020000 sub rsp, 0x2e8', '44ae331 4989f2 mov r10, rsi', '44ae334 4889fb mov rbx, rdi', '44ae337 4d8b7110 mov r14, qword ptr [r9 + 0x10]', '44ae33b 4d8b7918 mov r15, qword ptr [r9 + 0x18]', '44ae33f 498b7128 mov rsi, qword ptr [r9 + 0x28]', '44ae343 498b7930 mov rdi, qword ptr [r9 + 0x30]', '44ae3bc 4d8b6120 mov r12, qword ptr [r9 + 0x20]', '44ae425 4d8b6938 mov r13, qword ptr [r9 + 0x38]', '44ae48e 4983fd09 cmp r13, 9', '44ae492 0f86c6010000 jbe 0x44ae65e', '44ae498 4c8b9c2428030000 mov r11, qword ptr [rsp + 0x328]', '44ae4a0 4c8b8c2420030000 mov r9, qword ptr [rsp + 0x320]', '44ae4a8 31ed xor ebp, ebp', '44ae4aa 80fa03 cmp dl, 3', '44ae4ad 400f94c5 sete bpl', '44ae4b1 488d15585cfafb lea rdx, [rip - 0x405a3a8]', '44ae4b8 f20f1004ea movsd xmm0, qword ptr [rdx + rbp*8]', '44ae4bd 4c89b424e8000000 mov qword ptr [rsp + 0xe8], r14', '44ae4c5 4c89bc24f0000000 mov qword ptr [rsp + 0xf0], r15', '44ae4cd 4c89a424f8000000 mov qword ptr [rsp + 0xf8], r12', '44ae4d5 4889b42400010000 mov qword ptr [rsp + 0x100], rsi', '44ae4dd 4889bc2408010000 mov qword ptr [rsp + 0x108], rdi', '44ae4e5 4c89ac2410010000 mov qword ptr [rsp + 0x110], r13', '44ae4ed 410fb6d0 movzx edx, r8b', '44ae4f1 0f57c9 xorps xmm1, xmm1', '44ae4f4 84d2 test dl, dl', '44ae4f6 7508 jne 0x44ae500', '44ae4f8 f20f100de0aefafb movsd xmm1, qword ptr [rip - 0x4055120]', '44ae500 418b7108 mov esi, dword ptr [r9 + 8]', '44ae504 89b42450010000 mov dword ptr [rsp + 0x150], esi', '44ae50b 498b31 mov rsi, qword ptr [r9]', '44ae50e 4889b42448010000 mov qword ptr [rsp + 0x148], rsi', '44ae516 410f1012 movups xmm2, xmmword ptr [r10]', '44ae51a 0f11942454010000 movups xmmword ptr [rsp + 0x154], xmm2', '44ae522 418b7210 mov esi, dword ptr [r10 + 0x10]', '44ae526 89b42464010000 mov dword ptr [rsp + 0x164], esi', '44ae52d 8b7110 mov esi, dword ptr [rcx + 0x10]', '44ae530 89b42478010000 mov dword ptr [rsp + 0x178], esi', '44ae537 0f1011 movups xmm2, xmmword ptr [rcx]', '44ae53a 0f11942468010000 movups xmmword ptr [rsp + 0x168], xmm2', '44ae542 48c784241801000000000000 mov qword ptr [rsp + 0x118], 0', '44ae54e 48c784242001000008000000 mov qword ptr [rsp + 0x120], 8', '44ae55a 0f57d2 xorps xmm2, xmm2', '44ae55d 0f11942428010000 movups xmmword ptr [rsp + 0x128], xmm2', '44ae565 f20f118c2438010000 movsd qword ptr [rsp + 0x138], xmm1', '44ae56e f20f11842440010000 movsd qword ptr [rsp + 0x140], xmm0', '44ae577 48899424c8000000 mov qword ptr [rsp + 0xc8], rdx', '44ae57f c784247c01000000010000 mov dword ptr [rsp + 0x17c], 0x100', '44ae58a 4c891c24 mov qword ptr [rsp], r11', '44ae58e 488dbc2480010000 lea rdi, [rsp + 0x180]', '44ae596 488db424c8000000 lea rsi, [rsp + 0xc8]', '44ae59e 4889ca mov rdx, rcx', '44ae5a1 4889c1 mov rcx, rax', '44ae5a4 4d89c8 mov r8, r9', '44ae5a7 41b901000000 mov r9d, 1', '44ae5ad ff15fd950302 call qword ptr [rip + 0x20395fd]', '0x2c3dc3e -> RELATIVE 0x64e7b90 -> 0x44ae320', '0x44ae5ad -> RELATIVE 0x64e7bb0 -> 0x44ae810', '0x2c3db33 jne 0x2c3db64 fallthrough 0x2c3db35', '0x2c3db8d je 0x2c3e696 fallthrough 0x2c3db93', '0x44ae430 jb 0x44ae48e fallthrough 0x44ae432', '0x44ae492 jbe 0x44ae65e fallthrough 0x44ae498', '0x44ae4f6 jne 0x44ae500 fallthrough 0x44ae4f8', 'lockup table 0000000000003440000000000018f540 commission 9a9999999999b93f', '256 x 184 bytes equal, SHA256 d5a34d2c00b42cf1646f8169df36df5a5238a0b319b5ea4dfb33925549ae8b87', '0x44ae4aa corrupted 80fa02 cmp dl, 2 mismatches [2, 3]']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')



def check(ok, label):
    if not ok:
        raise ValueError(label)


data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(data).hexdigest()
check(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'SHA')
print('RE-001 #3925 part-vaults-02 #115', digest, 'Capstone', cs.__version__)
sec = sections(data)
_, fdes = eh_frame_records(data, sec)


def read(addr, size):
    s, = [s for s in sec if s['type'] != 8 and s['address'] <= addr
          and addr + size <= s['address'] + s['size']]
    pos = s['offset'] + addr - s['address']
    return data[pos:pos + size]


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for start, end in [(0x2c3d6a0, 0x2c3e8ae), (0x44ae320, 0x44ae805),
                   (0x44ae810, 0x44af2e1), (0x2bdd3b0, 0x2bddab2),
                   (0x46dba10, 0x46dbb9f)]:
    f, = [f for f in fdes if f['start'] == start]
    check(f['end'] == end, 'FDE extent')
    print(f'FDE {start:#x}..{end:#x}')
    if start in (0x2c3d6a0, 0x44ae320):
        rows = list(md.disasm(read(start, end - start), start))
        check(rows[-1].address + rows[-1].size == end, 'decode')
        ins.update((r.address, r) for r in rows)

for a, b in [(0x2c3d6b1, 0x2c3d6b7), (0x2c3d7b3, 0x2c3d7b8),
             (0x2c3d94c, 0x2c3d951), (0x2c3db1c, 0x2c3db35),
             (0x2c3db64, 0x2c3dc44), (0x44ae32a, 0x44ae347),
             (0x44ae3bc, 0x44ae3c0), (0x44ae425, 0x44ae429),
             (0x44ae48e, 0x44ae5b3)]:
    while a < b:
        i = ins[a]
        print(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}')
        a += i.size
    check(a == b, 'instruction boundary')


def rip(i, operand):
    mem = i.operands[operand].mem
    check(mem.base == cs.x86.X86_REG_RIP, 'RIP base')
    return i.address + i.size + mem.disp


rela, = [s for s in sec if s['name'] == '.rela.dyn']
slots = {slot: (info, target) for slot, info, target in
         struct.iter_unpack('<QQq', read(rela['address'], rela['size']))
         if slot in (0x64e7b90, 0x64e7bb0)}
for site, target in [(0x2c3dc3e, 0x44ae320), (0x44ae5ad, 0x44ae810)]:
    slot = rip(ins[site], 0)
    check(ins[site].mnemonic == 'call' and slots[slot] == (8, target), 'call relocation')
    print(f'{site:#x} -> RELATIVE {slot:#x} -> {target:#x}')

for site, op, dest in [(0x2c3db33, 'jne', 0x2c3db64), (0x2c3db8d, 'je', 0x2c3e696),
                       (0x44ae430, 'jb', 0x44ae48e), (0x44ae492, 'jbe', 0x44ae65e),
                       (0x44ae4f6, 'jne', 0x44ae500)]:
    i = ins[site]
    check(i.mnemonic == op and i.operands[0].imm == dest and dest in ins, 'CFG edge')
    print(f'{site:#x} {op} {dest:#x} fallthrough {site+i.size:#x}')

base = ins[0x44ae596].operands[1].mem.disp
check(base == 0xc8 and ins[0x44ae32a].operands[1].imm + 6*8 + 8 ==
      ins[0x44ae4a0].operands[1].mem.disp == 0x320, 'first stack argument')
check(ins[0x2c3dc0f].operands[1].mem.disp == ins[0x2c3db7d].operands[0].mem.disp
      == ins[0x2c3db72].operands[0].mem.disp - 8, 'snapshot pointer')
table = rip(ins[0x44ae4b1], 1)
commission = read(rip(ins[0x44ae4f8], 1), 8)
check(ins[0x44ae4ad].mnemonic == 'sete' and ins[0x44ae4b8].operands[1].mem.scale == 8,
      'selector indexing')
print('lockup table', read(table, 16).hex(), 'commission', commission.hex())


def projection(compare):
    result = bytearray()
    for selector in range(256):
        ctx = bytearray([0xcc] * 0xb8)

        def put(site, value):
            dst = ins[site].operands[0]
            offset = dst.mem.disp - base
            check(dst.mem.base == cs.x86.X86_REG_RSP and dst.size == len(value), 'store')
            ctx[offset:offset+dst.size] = value

        closure = bytearray(i ^ selector for i in range(64))
        struct.pack_into('<Q', closure, 32, 3 + selector % 48)
        struct.pack_into('<Q', closure, 56, 10 + selector % 241)
        for load, store in [(0x44ae337, 0x44ae4bd), (0x44ae33b, 0x44ae4c5),
                            (0x44ae3bc, 0x44ae4cd), (0x44ae33f, 0x44ae4d5),
                            (0x44ae343, 0x44ae4dd), (0x44ae425, 0x44ae4e5)]:
            src = ins[load].operands[1]
            put(store, closure[src.mem.disp:src.mem.disp + src.size])
        for store in (0x44ae542, 0x44ae54e, 0x44ae57f):
            dst, val = ins[store].operands
            put(store, val.imm.to_bytes(dst.size, 'little'))
        put(0x44ae55d, bytes(16))
        put(0x44ae565, commission)
        put(0x44ae56e, read(table + 8 * (selector == compare.operands[1].imm), 8))
        for load, store in [(0x2c3db79, 0x44ae50e), (0x2c3db6e, 0x44ae504)]:
            src = ins[load].operands[1]
            put(store, bytes((selector + src.mem.disp - 0x60 + i) % 256 for i in range(src.size)))
        put(0x44ae577, bytes(8))
        put(0x44ae51a, b'\xbb' * 16)
        put(0x44ae526, b'\xbb' * 4)
        put(0x44ae530, b'\xaa' * 4)
        put(0x44ae53a, b'\xaa' * 16)
        result.extend(ctx)
    return result


crate = ROOT / 'src/node115-vault-create-context'
with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
    build = Path(tmp)
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-j2',
                    '--manifest-path', crate / 'Cargo.toml', '--target-dir', build], check=True)
    lib = build / 'release/libnode115_vault_create_context.rlib'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', HERE / 'probe.rs', '--extern',
                    f'node115_vault_create_context={lib}', '-o', build / 'probe'], check=True)
    actual = subprocess.check_output([build / 'probe'])

cmp_ins = ins[0x44ae4aa]
check(actual == projection(cmp_ins), 'Rust context mismatch')
print('256 x 184 bytes equal, SHA256', hashlib.sha256(actual).hexdigest())
bad = bytearray(cmp_ins.bytes)
bad[-1] ^= 1
mutant, = md.disasm(bytes(bad), cmp_ins.address)
changed = projection(mutant)
failed = [i for i in range(256) if actual[i*184:(i+1)*184] != changed[i*184:(i+1)*184]]
check(failed == [2, 3], 'mutant escaped')
print('0x44ae4aa corrupted', bad.hex(), mutant.mnemonic, mutant.op_str, 'mismatches', failed)
