"""RE-002 #3929. Read ELF data only. Run from the repository root."""
import hashlib
import io
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(data) == digest
print("node115", digest)
vendor = Path("src/node115-l1-block-number-precompile/vendor")
for path, expected in [
    ("alloy-sol-macro-expander-1.8.1/src/expand/function.rs",
     "510f57855335e3e29625a28be8b9c3e1c81d85962269c5239b8e414c6481adff"),
    ("alloy-sol-macro-expander-1.8.1/src/utils.rs",
     "c7281112562bd01f637fc2c588c4df83a6ea45f48db0f7c4a538d57520b5f265"),
    ("alloy-sol-types-1.7.3/src/types/function.rs",
     "39723fbbda289e401d86906cc628fb17870313db22d110bb6abe87edf19dba99"),
]:
    assert sha((vendor / path).read_bytes()) == expected
    print("comparison source", path, expected)
elf = ELFFile(io.BytesIO(data))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}


def read(section, va, n):
    offset = va - section["sh_addr"]
    assert 0 <= offset <= section["sh_size"] - n
    pos = section["sh_offset"] + offset
    return data[pos:pos+n]


for f, a, end, limit in [(0xe9e4f8, 0x4353990, 0x4353ec4, 0x4353ae1),
                         (0x129aae4, 0x4345480, 0x434ab9a, 0x4346035),
                         (0xeba158, 0x443c1c0, 0x443c5d6, 0x443c1ca)]:
    # These CIEs use pcrel sdata4 initial locations.
    size, back, rel, span = struct.unpack("<IIiI", read(eh, f, 16))
    cie = f + 4 - back
    assert cie in (0xca6ed8, 0x103d604) and size >= 12
    assert f + 8 + rel == a and a + span == end
    body = read(text, a, span)
    print(f"fde {f:x} [{a:x},{end:x}) sha256 {sha(body)}")
    for i in md.disasm(body[:limit-a], a):
        assert i.address == a
        ins[a] = i
        a += i.size
    assert a == limit

rela = elf.get_section_by_name(".rela.dyn")
symbols = elf.get_section(rela["sh_link"])
slots = {}
for off, info, add in struct.iter_unpack("<QQq", rela.data()):
    if off in (0x64df480, 0x64df4a0, 0x64df508, 0x64df8c0):
        assert off not in slots
        if info == 8:
            slots[off] = add
        else:
            assert info & 0xffffffff == 6 and add == 0
            slots[off] = symbols.get_symbol(info >> 32).name
assert slots == {0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
                 0x64df508: "memcpy", 0x64df8c0: 0x64040e8}


def check(va, *lines):
    for line in lines:
        i = ins[va]
        actual = i.mnemonic + " " + i.op_str
        assert actual == line, (hex(va), actual, line)
        va += i.size


def slot(va, expected, op="call"):
    i = ins[va]
    m = i.operands[-1].mem
    assert i.mnemonic == op and i.reg_name(m.base) == "rip"
    dest = va + i.size + m.disp
    assert dest == expected
    val = slots[dest]
    print(f"{va:x} {op} [{dest:x}] ->", hex(val) if isinstance(val, int) else val)


# Verify the field origins and both complete 16+4 argument copies.
check(0x43539e5, "cmp rdx, qword ptr [rax + 0x28]", "jae 0x4353eb7",
      "mov r13, rdi", "mov rax, qword ptr [rax + 0x20]", "imul rdx, rdx, 0x158",
      "cmp byte ptr [rax + rdx + 0x12c], 1", "jne 0x4353d74", "mov r12, rcx",
      "lea r15, [rcx + 0x84]", "add rax, rdx")
check(0x4353a79, "cmp dword ptr [rsp + 8], 1", "jne 0x4353d74",
      "mov qword ptr [rsp], r13", "mov rax, r12", "add rax, 0x70")
for start, site, head, tail, origin in [
        (0x4353a34, 0x4353a74, "rax + 0x12d", "rax + 0x13d", "row+12d"),
        (0x4353aa3, 0x4353adc, "rax", "rax + 0x10", "arg4+70")]:
    check(start, "lea rdx, [rsp + 0x38]", "mov ecx, dword ptr [r15 + 0x10]",
          "mov dword ptr [rsp + 0x48], ecx", "movups xmm0, xmmword ptr [r15]",
          "movups xmmword ptr [rsp + 0x38], xmm0", "lea rcx, [rsp + 0x4c]",
          f"movdqu xmm0, xmmword ptr [{head}]", "movdqu xmmword ptr [rsp + 0x4c], xmm0",
          f"mov eax, dword ptr [{tail}]", "mov dword ptr [rsp + 0x5c], eax",
          "mov qword ptr [rsp + 0x30], r14", "lea rdi, [rsp + 8]", "mov rsi, r14",
          "call 0x4345480")
    print(f"{site:x} -> 4345480 rdx=arg4+84 rcx={origin} width=20")
check(0x43454a0, "mov r14, rcx", "mov r15, rdx")
check(0x43455f9, "mov qword ptr [rsp + 0x30], r14")
check(0x43457b3, "mov qword ptr [rsp + 0x28], r15")
check(0x4345a3b, "mov edi, 0x24")
check(0x4345a4f, "mov r12, rax", "mov qword ptr [rsp + 0xa00], 0x24",
      "mov qword ptr [rsp + 0xa08], rax", "mov dword ptr [rax], 0x3182a070",
      "mov qword ptr [rsp + 0xa10], 4")
for va in (0x4345a40, 0x4345b08, 0x4345b1f):
    slot(va, 0x64df480)
check(0x4345b03, "mov edi, 0x20")
check(0x4345b17, "mov rbx, rax", "mov edi, 0x20")
check(0x4345b2e, "mov qword ptr [rsp + 0x300], 1", "mov qword ptr [rsp + 0x308], rbx",
      "mov qword ptr [rsp + 0x310], 0", "mov qword ptr [rsp + 0x318], 4",
      "mov qword ptr [rsp + 0x320], rax", "mov qword ptr [rax], 0x20",
      "mov qword ptr [rsp + 0x328], 1", "mov rbp, qword ptr [rsp + 0x310]",
      "cmp rbp, qword ptr [rsp + 0x300]", "jne 0x4345b95")
check(0x4345b95, "mov rax, qword ptr [rsp + 0x308]", "mov rcx, rbp", "shl rcx, 5")
check(0x4345bc1, "inc rbp", "mov qword ptr [rsp + 0x310], rbp")
check(0x4345bf4, "mov r14, qword ptr [rsp + 0x300]", "mov rax, qword ptr [rsp + 0x308]",
      "mov qword ptr [rsp + 8], rax", "jmp 0x4345c35")
slot(0x4345c3b, 0x64df4a0)
check(0x4345c41, "mov r13, rbp", "shl r13, 5", "mov rbx, r14", "shl rbx, 5",
      "cmp rbp, 1", "ja 0x4349ec6", "mov r15d, 4", "test rbp, rbp", "je 0x4345c76",
      "lea rdi, [r12 + r15]", "mov rsi, qword ptr [rsp + 8]", "mov rdx, r13")
slot(0x4345c70, 0x64df508)
check(0x4345c76, "add r15, r13")
slot(0x4345c88, 0x64df4a0)
check(0x4345c8e, "mov r12, qword ptr [rsp + 0xa08]", "mov rbx, qword ptr [rsp + 0xa00]",
      "cmp r15, rbx", "jne 0x4345cbe", "test r15, r15", "je 0x4345cea",
      "test r12b, 1", "jne 0x4345cfb", "mov rax, r12", "or rax, 1")
slot(0x4345cb5, 0x64df8c0, "mov")
check(0x4345cbc, "jmp 0x4345d05")
check(0x4345d05, "mov qword ptr [rsp + 0xa00], r13", "mov qword ptr [rsp + 0xa08], r12",
      "mov qword ptr [rsp + 0xa10], r15", "lea rbx, [rsp + 0xa18]",
      "mov qword ptr [rsp + 0xa18], rax")
check(0x4345ed0, "mov byte ptr [rsp + 0x152c], 1", "mov rax, qword ptr [rsp + 0x28]",
      "movups xmm0, xmmword ptr [rax]", "movups xmmword ptr [rsp + 0x152d], xmm0",
      "mov eax, dword ptr [rax + 0x10]", "mov dword ptr [rsp + 0x153d], eax")
check(0x4345f03, "movups xmm0, xmmword ptr [rsp + 0xa00]",
      "movups xmm1, xmmword ptr [rsp + 0xa10]", "movaps xmmword ptr [rsp + 0x1470], xmm1",
      "movaps xmmword ptr [rsp + 0x1460], xmm0")
check(0x4345ffa, "lea r13, [rsp + 0xc60]", "mov rdi, r13", "call 0x43559d0",
      "lea rsi, [rsp + 0x1430]", "mov edx, 0x120", "mov rdi, r13")
slot(0x434601a, 0x64df508)
check(0x4346020, "lea rdi, [rsp + 0x300]", "lea rsi, [rsp + 0xb80]", "call 0x443c1c0")
print("4346030 -> 443c1c0 RSI+0x110 descriptor(0x64040e8,ptr,len=36,ptr|1) RSI+0x1dc=1 RSI+0x1dd=entry.RDX[0:20]")

# Static byte provenance through three straight-line runs of MOVs. Distinct
# address bytes are labels. Missing writes/reads fail instead of giving zero.
check(0x4345a8f, "mov rax, qword ptr [rsp + 0x30]")
for va in (0x4353a74, 0x4353adc, 0x4345a66, 0x4345aa1, 0x4345c70, 0x434601a, 0x4346030):
    print(f"{va:x} raw {ins[va].bytes.hex()}")
selector = ins[0x4345a66].operands[1].imm.to_bytes(4, "little")


def word(tail):
    stack, regs, buf = {}, {}, {}
    for start, stop, heap in [(0x4345a78, 0x4345a8f, {}),
                              (0x4345a94, 0x4345b03, dict(enumerate(range(20)))),
                              (0x4345ba4, 0x4345bc1, buf)]:
        while start < stop:
            i = tail if start == tail.address else ins[start]
            assert i.mnemonic in ("mov", "movdqu", "movdqa")
            dst, src = i.operands
            mem = dst if dst.type == X86_OP_MEM else src
            assert mem.type == X86_OP_MEM
            base = i.reg_name(mem.mem.base)
            assert base in ("rsp", "rax")
            if mem.mem.index:
                assert heap is buf and i.reg_name(mem.mem.index) == "rcx"  # first word, index 0
            region = stack if base == "rsp" else heap
            pos = mem.mem.disp
            n = mem.size
            if src.type == X86_OP_MEM:
                assert dst.type == X86_OP_REG
                regs[dst.reg] = [region[pos+j] for j in range(n)]
            else:
                if src.type == X86_OP_IMM:
                    assert src.imm == 0
                    labels = [None] * n
                else:
                    labels = regs[src.reg]
                assert len(labels) == n
                region.update(enumerate(labels, pos))
            start += i.size
        assert start == stop
    return [buf[j] for j in range(32)]


tail = ins[0x4345aa1]
mapping = word(tail)
assert mapping == [None]*12 + list(range(20))
print("4345a66 selector", selector.hex(), "4345c70 append zero[12] || RCX[0:20]")
vectors = Path(__file__).with_name("vectors.txt").read_text().splitlines()
assert len(vectors) == 3
for address, expected in zip((bytes(20), bytes([255])*20, bytes(range(1, 21))), vectors):
    encoded = selector + bytes(0 if j is None else address[j] for j in mapping)
    assert encoded.hex() == expected
    print("sol! probe match", expected)

bad = bytearray(tail.bytes)
assert bad[-1] == 16
bad[-1] -= 1
changed, = md.disasm(bytes(bad), tail.address)
wrong = word(changed)
diff = [4+j for j in range(32) if mapping[j] != wrong[j]]
assert diff == [32, 33, 34, 35]
print(f"control {tail.address:x} {tail.bytes.hex()}->{bad.hex()} rejected at calldata offsets", *diff)
