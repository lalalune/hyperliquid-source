"""Run from repository root. Static ELF reads and independent Rust tests only."""
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("assertions required")
with target.open("rb") as stream:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    sections = {name: elf.get_section_by_name(name) for name in (".text", ".eh_frame")}

    def read(name, va, size):
        section = sections[name]
        offset = va - section["sh_addr"]
        assert 0 <= offset <= section["sh_size"] - size
        stream.seek(section["sh_offset"] + offset)
        return stream.read(size)

    print("RE-005 #3907 Linux x86-64 #115", digest, "Capstone", cs.__version__)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    instructions = {}
    for fde, start, length in [(0x115fcb4, 0x2986c90, 1184),
                               (0xd73264, 0x298f160, 706),
                               (0xd787ec, 0x2a00700, 681)]:
        size, back, delta, span = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
        cie = read(".eh_frame", fde + 4 - back, 24)
        # CIE v1 zR or zPLR, final augmentation field R = pcrel sdata4.
        assert cie[4:17] == bytes.fromhex("00000000017a5200017810011b") or (
            cie[4:18] == bytes.fromhex("00000000017a504c520001781007") and cie[23] == 0x1b)
        assert size >= 12 and fde + 8 + delta == start and span == length
        body = read(".text", start, span)
        rows = {i.address: i for i in decoder.disasm(body, start)}
        assert sum(i.size for i in rows.values()) == span
        branches = [i for i in rows.values() if i.group(cs.CS_GRP_JUMP)]
        for i in branches:
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in rows
        assert any(i.mnemonic == "ret" for i in rows.values())
        print(f"FDE {fde:#x} {start:#x}..{start+span:#x} {span} bytes",
              len(rows), "instructions", len(branches), "local jumps", hashlib.sha256(body).hexdigest())
        instructions.update(rows)

def expect(va, mnemonic, operands):
    if isinstance(va, bool):
        raise ValueError("expect va must not be bool")
    i = instructions[va]
    assert (i.mnemonic, i.op_str) == (mnemonic, operands), (hex(va), i.mnemonic, i.op_str)
    print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

for va, dest in [(0x2986efd, 0x298f160), (0x298f1c1, 0x2a00700), (0x298f1e7, 0x2a00700)]:
    expect(va, "call", hex(dest))
expect(0x2986cca, "js", "0x2986cd7")
expect(0x2986ccc, "mov", "r15d, 6")
expect(0x2986d05, "mov", "r15d, 3")
expect(0x2986d94, "cmp", "rbx, 0x38")
expect(0x2986dd4, "cmp", "r12, rbx")
expect(0x2986dd7, "jb", "0x2987096")
expect(0x2986de7, "mov", "qword ptr [rsp + 0x18], rsi")
expect(0x2986dec, "call", "qword ptr [rip + 0x3b58aae]")
expect(0x2986ef8, "mov", "rsi, qword ptr [rsp + 0x18]")
expect(0x2986f19, "cmp", "cl, 2")
expect(0x2986f1c, "je", "0x29870e0")
expect(0x2986f64, "mov", "rdx, qword ptr [rax + 8]")
expect(0x2986f6b, "add", "rax, rbx")
expect(0x2986f6e, "jb", "0x29870f4")
expect(0x2986f74, "cmp", "rax, r12")
expect(0x2986f7c, "jne", "0x29870cf")
expect(0x29870cf, "sub", "r12, rdx")
expect(0x29870d4, "mov", "r15d, 8")
expect(0x29870da, "mov", "rbp, r12")
expect(0x29870dd, "mov", "r13, rbx")
expect(0x2987099, "mov", "qword ptr [rax], r15")
expect(0x298709c, "mov", "qword ptr [rax + 8], r13")
expect(0x29870a0, "mov", "qword ptr [rax + 0x10], rbp")

# Change the mismatch edge in memory only. It must fail the same predicate.
va = 0x2986f7c
original = instructions[va]
bad = bytearray(original.bytes)
bad[1] ^= 1
instructions[va] = next(decoder.disasm(bytes(bad), va))
try:
    expect(va, "jne", "0x29870cf")
except AssertionError:
    assert instructions[va].mnemonic == "je"
    print("rejected mutated JNE -> JE at", hex(va))
else:
    raise AssertionError("mutation accepted")
instructions[va] = original

print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
command = ["cargo", "+1.95.0", "test", "-j2", "--offline", "--locked",
           "--manifest-path", "src/node115-rlp-flag-pair/Cargo.toml", "--target-dir", "work/build28"]
print(" ".join(command), flush=True)
subprocess.run(command, check=True)
