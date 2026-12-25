"""Static #115 certificate scratch comparison. Only the owned Rust probe runs."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
root = packet.parents[2]
target = root / "artifacts/node/115/hl-node"
raw = target.read_bytes()
digest = hashlib.sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-008 #3926 Linux x86-64 #115", digest)
print("capstone", cs.__version__, "pyelftools", elftools.__version__)
with target.open("rb") as f:
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    eh = elf.get_section_by_name(".eh_frame")
    delta = text["sh_addr"] - text["sh_offset"]
    rel = {addr: add for addr, info, add in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
    assert eh["sh_addr"] == eh["sh_offset"]
    assert next(elf.address_offsets(0x456d73)) == 0x456d73

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(fde, start, size):
    # Both indexed CIEs use signed PC-relative 32-bit FDE starts.
    length, back, pc, span = struct.unpack_from("<IIiI", raw, fde)
    assert eh["sh_addr"] <= fde < fde + length + 4 <= eh["sh_addr"] + eh["sh_size"]
    assert fde + 4 - back in (0xca6ed8, 0x103d604)
    assert (fde + 8 + pc, span) == (start, size)
    code = raw[start-delta:start-delta+size]
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == size
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in ins
    print(f"FDE {fde:#x} {start:#x}+{size} decoded={len(ins)}")
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def expect(ins, addr, ops):
    for op in ops.split("|"):
        i = ins[addr]
        assert i.mnemonic + " " + i.op_str == op, (hex(addr), i.op_str, op)
        show(i)
        addr += i.size
    return addr


def call(ins, addr, dest):
    i = ins[addr]
    assert i.mnemonic == "call"
    show(i)
    operand = i.operands[0]
    if operand.type == cs.CS_OP_MEM:
        assert operand.mem.base == cs.x86.X86_REG_RIP and not operand.mem.index
        slot = addr + i.size + operand.mem.disp
        assert rel[slot] == dest
        print(f"  RELATIVE {slot:#x} -> {dest:#x}")
    else:
        assert operand.type == cs.CS_OP_IMM and operand.imm == dest
    return addr + i.size


handler = body(0xca7208, 0x141e264, 21)
expect(handler, 0x141e268, "test rdi, rdi|jne 0x141e273")
call(handler, 0x141e26d, 0x141e280)
call(handler, 0x141e273, 0x141e251)
overflow = body(0xca7224, 0x141e280, 29)
expect(overflow, 0x141e284, "lea rdi, [rip - 0xfc7518]")
assert raw[0x456d73:0x456d84] == b"capacity overflow"
print("0x456d73 capacity overflow")
oom = body(0xca71ec, 0x141e251, 19)
expect(oom, 0x141e255, "mov rax, rdi|mov rdi, rsi|mov rsi, rax")
call(oom, 0x141e25e, 0x5c827a0)


def compare(kind, caller, site, wrapper, base, ok, fail, eager, core, probe):
    first, short, join, compact = {
        "QC": (0x4de64cb, 0x53e6aa0, 0x4de64d5, 0x5b2d7c0),
        "TC": (0x4dbf971, 0x53ea3d0, 0x4dbf97b, 0x5b2e330),
    }[kind]
    assert expect(caller, first, f"cmp rsi, 2|jae {site:#x}") == join
    prep = "lea rdi, [rsp + 0x30]" if kind == "QC" else "mov rdi, r15"
    call(caller, expect(caller, join, prep), compact)
    long = site + 29
    expect(caller, site, f"cmp rsi, 0x15|jae {long:#x}")
    at = expect(caller, site+6, "lea rcx, [rsp + 0x10]|mov edx, 1|mov rdi, r14")
    assert expect(caller, call(caller, at, short), f"jmp {join:#x}") == long
    at = expect(caller, long, "lea rdx, [rsp + 0x10]|mov rdi, r14")
    expect(caller, call(caller, at, base), f"jmp {join:#x}")
    cap = wrapper[base+23].operands[1].imm
    at = expect(wrapper, base+11,
                "mov rax, rsi|shr rax, 1|mov rcx, rsi|sub rcx, rax|"
                f"cmp rsi, {cap:#x}|mov eax, {cap:#x}|cmovb rax, rsi|"
                "cmp rax, rcx|cmovbe rax, rcx|cmp rax, 0x31|"
                "mov r14d, 0x30|cmovae r14, rax")
    if kind == "QC":
        at = expect(wrapper, at, "mov rax, r14|shl rax, 5|lea r12, [rax + rax*2]")
        stride = 3 << 5
    else:
        at = expect(wrapper, at, "imul r12, r14, 0x68")
        stride = 0x68
    limit = wrapper[at].operands[1].imm
    at = expect(wrapper, at, f"movabs rax, {limit:#x}|cmp rcx, rax|jbe {ok:#x}|"
                "xor edi, edi|mov rsi, r12")
    assert call(wrapper, at, 0x141e264) == ok
    at = expect(wrapper, ok, f"mov rbx, rdx|test r12, r12|je {eager-9:#x}|"
                "mov r13, rdi|mov rbp, rsi|mov rdi, r12")
    at = call(wrapper, at, 0x6355830)
    expect(wrapper, at, f"test rax, rax|je {fail:#x}|mov r15, rax|"
           f"mov rsi, rbp|mov rdi, r13|jmp {eager:#x}")
    call(wrapper, expect(wrapper, fail, "mov edi, 8|mov rsi, r12"), 0x141e264)
    at = expect(wrapper, eager, "xor r8d, r8d|cmp rsi, 0x41|setb r8b|"
                "mov rdx, r15|mov rcx, r14|mov r9, rbx")
    call(wrapper, at, core)

    # Piecewise oracle from unsigned compare/select blocks above.
    def oracle(n, threshold):
        if n < caller[site].operands[1].imm:
            return "short"
        half = n - (n >> 1)
        if half > limit:
            return "overflow"
        selected = n if n < cap else cap
        if selected <= half:
            selected = half
        rows = selected if selected >= 49 else 48
        return f"{rows} {rows*stride} {int(n < threshold)}"

    counts = sorted(set(range(2*cap+4)) | {2*limit+d for d in range(-3, 4)} | {2**64-1})
    data = "".join(f"{kind} {n}\n" for n in counts)
    got = subprocess.check_output([probe], input=data, text=True).splitlines()
    cmp = wrapper[eager+3]
    for n, value in zip(counts, got, strict=True):
        assert value == oracle(n, cmp.operands[1].imm), (kind, n, value)
        if n in (20, 21, 64, 65, cap+1, 2*cap, 2*cap+1, 2*limit, 2*limit+1):
            print(kind, n, value)
    print(kind, len(counts), "Rust comparisons, zero mismatches")
    # Corrupt the decoded input independently of digest and instruction checks.
    bad = bytearray(cmp.bytes)
    bad[cmp.imm_offset] ^= 1
    mutant, = md.disasm(bytes(bad), cmp.address)
    show(mutant)
    differences = [n for n, v in zip(counts, got) if v != oracle(n, mutant.operands[1].imm)]
    assert differences == [64]
    print(kind, "mutant rejected at", differences)


rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
    lib = Path(tmp) / "libnode115_certificate_long_sort.rlib"
    probe = Path(tmp) / "probe"
    opts = rust + ["--edition=2024", "-O"]
    subprocess.run(opts + ["--crate-name=node115_certificate_long_sort", "--crate-type=rlib",
                           root / "src/node115-certificate-long-sort/lib.rs", "-o", lib], check=True)
    subprocess.run(opts + [packet / "probe.rs", "--extern",
                           f"node115_certificate_long_sort={lib}", "-o", probe], check=True)
    compare("QC", body(0x12fb394, 0x4de6470, 453), 0x4de65c9,
            body(0x130f4c4, 0x4f39140, 247), 0x4f39140, 0x4f391a1,
            0x4f3920b, 0x4f391d1, 0x4fab020, probe)
    compare("TC", body(0x12f825c, 0x4dbf950, 289), 0x4dbfa0b,
            body(0x130fcc0, 0x4f3ada0, 232), 0x4f3ada0, 0x4f3adfa,
            0x4f3ae60, 0x4f3ae2a, 0x4fa2c00, probe)
