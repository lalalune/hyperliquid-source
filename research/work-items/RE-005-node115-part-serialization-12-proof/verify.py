"""Static #115 completed Tx comparison. Run from repository root."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Assertions required")

target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3907 #115", digest)
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
elf = ELFFile(target.open("rb"))
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       elf.get_dwarf_info().structs, for_eh_frame=True)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    return elf.stream.read(size)


ins = {}
# .eh_frame VAs from work/index/node-115-fde.tsv, checked against the ELF.
for va, start, end in [
    (0x13aa7bc, 0x5a806f0, 0x5a81584),
    (0x1303f8c, 0x4e49490, 0x4e49960),
    (0x130928c, 0x4eff5f0, 0x4eff946),
    (0xf9c404, 0x5821150, 0x5821243),
    (0xf9c43c, 0x5821250, 0x5821335),
    (0xf9c800, 0x5824b60, 0x5824c59),
]:
    fde = frames._parse_entry_at(va - eh["sh_addr"])
    assert (fde["initial_location"], fde["address_range"]) == (start, end-start)
    print(f"FDE {va:x} [{start:x},{end:x})")
    ins.update((i.address, i) for i in md.disasm(read(start, end-start), start))


def check(pc, expected):
    i = ins[pc]
    actual = f"{i.mnemonic} {i.op_str}"
    assert actual == expected, (hex(pc), actual, expected)
    print(f"{pc:x} {i.bytes.hex()} {actual}")
    return i


def block(pc, *ops):
    if not ops:
        raise ValueError("block requires at least one expected op")
    for expected in ops:
        pc += check(pc, expected).size
    return pc


limit = check(0x5a80918, "mov qword ptr [rbx + 0xe8], 0x989680").operands[1].imm
for pc, reg in [(0x4e4954f, "rcx"), (0x4e495d7, "rax"), (0x4e49746, "rax")]:
    block(pc, "mov qword ptr [rsp + 8], 1", f"mov qword ptr [rsp + 0x10], {reg}",
          "mov qword ptr [rsp + 0x28], 0", "lea rdi, [rsp + 0x40]",
          "lea rsi, [rsp + 8]", "call 0x4eff5f0")
block(0x4eff601, "mov r14, rsi", "mov rbx, rdi", "lea rdi, [rsp + 0x28]",
      "call 0x5821150", "movzx eax, byte ptr [rsp + 0x28]", "cmp al, 0x12",
      "jne 0x4eff69f", "mov eax, dword ptr [rsp + 0x2c]", "test eax, eax",
      "je 0x4eff6d0", "cmp eax, 1", "jne 0x4eff748")
block(0x4eff63f, "mov rsi, r14", "call 0x5824b60", "movzx eax, byte ptr [rsp + 0x28]",
      "cmp al, 0x12", "jne 0x4eff771")
assert block(0x4eff771, "mov ecx, dword ptr [rsp + 0x29]", "mov edx, dword ptr [rsp + 0x2c]",
             "mov dword ptr [rbx + 4], edx", "mov dword ptr [rbx + 1], ecx",
             "movups xmm0, xmmword ptr [rsp + 0x30]", "mov rcx, qword ptr [rsp + 0x40]",
             "mov qword ptr [rbx + 0x18], rcx", "mov byte ptr [rbx], al",
             "movups xmmword ptr [rbx + 8], xmm0", "jmp 0x4eff8b3") == 0x4eff798
block(0x5824b6e, "mov r14, rsi", "mov rbx, rdi", "lea rdi, [rsp + 8]", "call 0x5821250",
      "movzx eax, byte ptr [rsp + 8]", "cmp al, 0x12", "jne 0x5824bb0",
      "mov r15, qword ptr [rsp + 0x10]", "cmp qword ptr [r14], 0", "je 0x5824bd4",
      "mov rax, qword ptr [r14 + 0x20]", "add rax, r15", "jb 0x5824ba8",
      "mov rcx, qword ptr [r14 + 8]", "mov qword ptr [r14 + 0x20], rax",
      "cmp rax, rcx", "jbe 0x5824bd4", "mov byte ptr [rbx], 2", "jmp 0x5824c47")
block(0x5824bd4, "mov rbp, qword ptr [r14 + 0x18]", "sub rbp, r15", "jae 0x5824be2",
      "mov byte ptr [rbx], 1", "jmp 0x5824c47")
block(0x5824c30, "mov qword ptr [r14 + 0x10], r13", "mov qword ptr [r14 + 0x18], rbp")
check(0x5824c44, "mov byte ptr [rbx], 0x12")

charge = 0
for base, width, slow in [(0x5821150, 4, 0x58211e7), (0x5821250, 8, 0x58212f1)]:
    check(base+1, "cmp dword ptr [rsi], 1")
    charge += check(base+20, f"add rax, {width}").operands[1].imm
    block(base+24, "mov qword ptr [rsi + 0x20], rax", "cmp rax, rcx",
          f"jbe {base+41:#x}")
    block(base+41, "mov rax, qword ptr [rsi + 0x18]", f"cmp rax, {width}",
          f"jbe {slow:#x}", "mov rcx, qword ptr [rsi + 0x10]", "movzx edx, byte ptr [rcx]")
block(0x582118a, "cmp edx, 0xfb", "jae 0x582119a", "mov r8d, 1", "jmp 0x58211ce")
block(0x582128a, "cmp rdx, 0xfb", "jae 0x582129b")
block(0x582129b, "add edx, 0xffffff05", "cmp edx, 3", "ja 0x582131d")
lea = check(0x58212a6, "lea r8, [rip - 0x4eeb6d1]")
table = lea.address + lea.size + lea.disp
block(0x58212ad, "movsxd rdx, dword ptr [r8 + rdx*4]", "add rdx, r8", "jmp rdx")
entry = table + (253-251)*4
offset = read(entry, 4)
print(f"fd entry {entry:x} {offset.hex()}")
dest = table + struct.unpack("<i", offset)[0]
block(dest, "mov rdx, qword ptr [rcx + 1]", "mov r8d, 9", "jmp 0x58212d7")
prefix = ins[0x5821192].operands[1].imm + ins[dest+4].operands[1].imm
for pc in [0x58211ce, 0x58212d7]:
    block(pc, "add rcx, r8", "sub rax, r8", "mov qword ptr [rsi + 0x10], rcx",
          "mov qword ptr [rsi + 0x18], rax")

# Project the verified unsigned branches for a four-byte body.
def expected(length):
    total = charge + length
    if total >= 1 << 64:
        return "limit", prefix, charge
    if total > limit:
        return "limit", prefix, total
    if length > 4:
        return "short", prefix, total
    return "tx", prefix + length, total


cmd = ("cargo +1.95.0 test -j2 --locked --offline --manifest-path "
       "src/node115-replay-completed-payload/Cargo.toml --test tx_diagnostic "
       "-- --nocapture --test-threads=1")
print(cmd)
out = subprocess.check_output(cmd.split(), text=True)
print(out.split("test result:")[0].strip())
assert "test result: ok. 2 passed" in out
seen = []
for line in out.splitlines():
    if "tx-case " in line:
        n, kind, used, charged = line.split("tx-case ")[1].split()
        assert (kind, int(used), int(charged)) == expected(int(n))
        seen.append(int(n))
assert seen == [4, 5, limit-charge, limit-charge+1, (1<<64)-charge-1, (1<<64)-charge]
print("PASS 6/6 Tx cases, each plain and compressed")
