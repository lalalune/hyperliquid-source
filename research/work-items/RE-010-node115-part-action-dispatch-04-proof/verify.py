"""RE-010 #3924. Static ELF checks only. Run from repository root."""
import hashlib
import io
from pathlib import Path
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path("tools").resolve()))
from fde_extents import eh_frame_records

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER, WRITER, NEXT = 0x2bfb830, 0x3c17fc0, 0x4506370
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def check(ins):
    def expect(pc, text):
        i = ins[pc]
        require(f"{i.mnemonic} {i.op_str}" == text, hex(pc))

    expect(0x2bfb887, "jne 0x2bfbcf4")
    expect(0x3c17fe0, "call 0x4717930")
    expect(0x3c18017, "jno 0x3c18050")
    expect(0x3c18050, "mov rdi, qword ptr [rax + 0xb8]")
    expect(0x3c1805a, "je 0x3c18087")
    expect(0x3c1805c, "mov rdx, qword ptr [rax + 0xb0]")
    expect(0x3c18078, "sub rsi, r8")
    expect(0x3c1807b, "ja 0x3c1808d")
    expect(0x3c1808d, "mov rax, qword ptr [rax + 0xa8]")
    for pc, reg, src in [(0x3c18094, "rdi", "rdx"), (0x3c1809b, "rcx", "rcx"),
                         (0x3c180a2, "rdx", "rsi")]:
        expect(pc, f"imul {reg}, {src}, 0x38")
    expect(0x3c180a9, "mov r8d, 2")
    expect(0x3c180f3, "call 0x4506370")
    expect(0x4506374, "cmp rax, 2")
    expect(0x4506378, "jne 0x45063b5")
    expect(0x4506389, "jne 0x45063a8")
    expect(0x450638b, "movups xmm0, xmmword ptr [rdi + 0x18]")
    expect(0x450638f, "movups xmmword ptr [rcx], xmm0")
    expect(0x45063a2, "je 0x4506588")
    expect(0x4506588, "xor eax, eax")
    expect(0x45063a8, "lea rdx, [rax + 0x38]")
    expect(0x45063af, "lea rdx, [rax + 8]")
    expect(0x3c18101, "mov r12, rdx")
    expect(0x3c18104, "mov r14, qword ptr [rdx + 8]")
    expect(0x3c1810b, "je 0x3c180f0")
    expect(0x3c1810d, "mov rbp, qword ptr [rax]")
    expect(0x3c18145, "jne 0x3c180f0")
    expect(0x3c18147, "mov qword ptr [r12 + 8], 0")
    for pc in (0x3c1815d, 0x3c181bb):
        expect(pc, "mov qword ptr [r12 + 0x10], rax")
    expect(0x3c18196, "jmp 0x3c180f0")


data = Path("artifacts/node/115/hl-node").read_bytes()
require(hashlib.sha256(data).hexdigest() == PIN, "digest")
print("RE-010 #3924 node #115", PIN, "Capstone", cs.__version__)
elf = ELFFile(io.BytesIO(data))
section = elf.get_section_by_name(".text")
delta = section["sh_addr"] - section["sh_offset"]
_, records = eh_frame_records(data)
ins = {}
for start, end in [(CALLER, 0x2bfbe1a), (WRITER, 0x3c18252), (NEXT, 0x45065c0)]:
    found = [r for r in records if r["start"] == start]
    require(len(found) == 1 and found[0]["end"] == end, "FDE")
    body = data[start-delta:end-delta]
    block = {i.address: i for i in decoder.disasm(body, start)}
    require(sum(i.size for i in block.values()) == len(body), "decode")
    for i in block.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            require(i.operands[0].imm in block, f"branch {i.address:x}")
    ins.update(block)
    print(f"FDE {found[0]['fde']:x} [{start:x},{end:x})", hashlib.sha256(body).hexdigest())

call = ins[0x2bfb874]
require(call.mnemonic == "call" and call.reg_name(call.operands[0].mem.base) == "rip", "call")
slot = call.address + call.size + call.disp
rels = [(r["r_info"], r["r_addend"]) for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
        if r["r_offset"] == slot]
require(rels == [(8, WRITER)], "relative relocation")
print(f"{call.address:x} via {slot:x} R_X86_64_RELATIVE -> {WRITER:x}")
check(ins)
for lo, hi in [(0x2bfb874, 0x2bfb88d), (0x3c18005, 0x3c18019),
               (0x3c18050, 0x3c181ce), (NEXT, 0x45063b5), (0x4506588, 0x4506590)]:
    for pc, i in ins.items():
        if lo <= pc < hi:
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

pc = 0x45063a8
bad = bytearray(ins[pc].bytes)
bad[-1] = 0x30
changed = next(decoder.disasm(bad, pc))
try:
    check({**ins, pc: changed})
except ValueError as e:
    require(str(e) == hex(pc), "wrong rejection")
    print(f"REJECT {pc:x} {bad.hex()} {changed.mnemonic} {changed.op_str}")
else:
    raise ValueError("accepted 48-byte advance")

count = 0
for capacity in range(1, 13):
    for head in range(capacity):
        for length in range(capacity + 1):
            tail = capacity - head
            end, overflow = (capacity, length-tail) if length > tail else (head+length, 0)
            spans = list(range(head, end)) + list(range(overflow))
            require(spans == [(head+i) % capacity for i in range(length)], "ring order")
            count += 1
print("two-span vs Rust test oracle", count, "PASS")
