"""Offline RE-007 #3920 caller check. Run from the checkout root."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLERS = {0x2c4d2f0: 0x118c7f0, 0x55b8420: 0x135c8e8, 0x55b93f0: 0x135c93c}
WRITERS = (0x448cd50, 0x448d3b0, 0x448d1f0)
SLOTS = (0x64e7c98, 0x64e7c90, 0x64e7c88)
ROW = 0x64e6ad8


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return sha256(data).hexdigest()


binary = Path("artifacts/node/115/hl-node")
check(sha(binary.read_bytes()) == DIGEST, "target digest")
print("node115", DIGEST)
with binary.open("rb") as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    code, origin = text.data(), text["sh_addr"]
    eh = elf.get_section_by_name(".eh_frame")
    frames, base = eh.data(), eh["sh_addr"]
    got = {slot: target for slot, info, target in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data())
        if info == 8 and slot in (*SLOTS, ROW)}


def body(va, size, fde):
    delta, length = struct.unpack_from("<iI", frames, fde - base + 8)
    check((fde + 8 + delta, length) == (va, size), "FDE")
    return code[va - origin:va - origin + size]


# Recompare archived unlinked Rust witnesses. Only four-byte relocation
# operands may differ. These are not objects from the new semantic tests.
for packet, starts in [
    ("RE-007-i3916-dex-user-switch", [(WRITERS[0], 822, 0xebd300)]),
    ("RE-001-i3920-dexreg-user-flags", [(WRITERS[2], 444, 0xebd390),
                                         (WRITERS[1], 444, 0xebd3dc)]),
]:
    path = Path("research/work-items") / packet
    records = json.loads((path / "records.json").read_text())
    check(records["target_sha256"] == DIGEST, packet)
    blob = (path / "body.bin").read_bytes()
    for (va, size, fde), record in zip(starts, records["functions"], strict=True):
        obj, blob = blob[:size], blob[size:]
        target = body(va, size, fde)
        check(record["start"] == va and record["end"] == va + size, "range")
        check(sha(obj) == record["source_sha256"], "object hash")
        check(sha(target) == record["target_body_sha256"], "text hash")
        diffs = [i for i in range(size) if obj[i] != target[i]]
        offsets = [r["offset"] for r in record["relocations"]]
        check(offsets == ([135, 419, 517, 546, 655, 758, 766, 818]
                          if size == 822 else [195, 314, 406]), "mask")
        mask = {i + j for i in offsets for j in range(4)}
        check(set(diffs) <= mask and not any(obj[i] for i in mask), "comparison")
        print(f"{va:#x} obj={sha(obj)} text={sha(target)} raw={size-len(diffs)}/{size}"
              f" outside={size-len(mask)} diffs={diffs}")
    check(not blob, "extra witness bytes")

md = Cs(CS_ARCH_X86, CS_MODE_64)


def decode(data, va):
    return {pc-va: (op + " " + args).strip()
            for pc, _, op, args in md.disasm_lite(data, va)}


lookup = decode(body(0x446b3f0, 113, 0x12a4efc), 0x446b3f0)
check(got[ROW] == 0x446b3f0 and lookup[5] == "cmp rsi, qword ptr [rdi + 0x10]"
      and lookup[9] == "jae 0x446b41d" and lookup[11] == "imul rbx, rsi, 0x510"
      and lookup[18] == "add rbx, qword ptr [rdi + 8]" and lookup[36] == "mov rax, rbx",
      "row lookup")
print("0x64e6ad8 -> 0x446b3f0 unsigned bounds, stride=0x510")
for i, va in enumerate(reversed(WRITERS[1:])):
    ops = decode(code[va-origin:va-origin+444], va)
    check(ops[386] == "cmp byte ptr [r13], 2" and ops[391] == f"je {va+419:#x}"
          and ops[410] == "mov byte ptr " + ("[r13 + 1]" if i else "[r13]") + ", bpl",
          "flag store")
    print(f"{va+410:#x} {ops[410]}")


def verify(va, data):
    ops = decode(data, va)

    def expect(at, instruction):
        check(ops.get(at) == instruction, f"{va+at:#x}: expected {instruction}, got {ops.get(at)}")

    def call(at, slot):
        check(data[at:at+2] == b"\xff\x15" and at in ops, "indirect call")
        check(va + at + 6 + struct.unpack_from("<i", data, at+2)[0] == slot, "slot")

    expect(0x11, "mov r15, r8")
    expect(0x14, "mov r14, rdi")
    registry = 0x1330 if va == 0x55b93f0 else 0x7c0
    expect(0x6e, f"add rsi, {registry:#x}")
    expect(0xf2, f"cmp rsi, qword ptr [r12 + {registry+16:#x}]")
    expect(0x10f, f"add rbx, qword ptr [r12 + {registry+8:#x}]")
    expect(0x84, "mov qword ptr [rsp + 0x90], rsi")
    expect(0x17, "movabs rbp, 0x8000000000000000")
    expect(0xc5, "mov rsi, qword ptr [rbx + 0x50]")
    expect(0x211, "mov eax, dword ptr [r15 + 0x68]")
    expect(0x215, "mov dword ptr [rsp + 0x140], eax")
    expect(0x21c, "movups xmm0, xmmword ptr [r15 + 0x58]")
    expect(0x221, "movaps xmmword ptr [rsp + 0x130], xmm0")
    expect(0x427, "xor eax, eax")
    expect(0x429, f"jmp {va+0x487:#x}")
    expect(0x42b, "mov qword ptr [rsp + 0x88], rsi")
    expect(0x47b, "mov rsi, qword ptr [rsp + 0x88]")
    expect(0x4d5, "mov byte ptr [rsp + 0x1a8], al")
    expect(0x5fd, "test al, al")
    expect(0x487, "movups xmm0, xmmword ptr [r15]")
    expect(0x49a, "movaps xmmword ptr [rsp + 0x150], xmm0")
    expect(0x4dc, "mov rcx, qword ptr [rsp + 0x150]")
    expect(0x4e4, "xor rbp, rcx")
    expect(0x4e7, "test rcx, rcx")
    expect(0x4ea, "mov r13d, 5")
    expect(0x4f0, "cmovs r13, rbp")
    expect(0x4f4, "test r13, r13")
    expect(0x4f7, f"je {va+0x56b:#x}")
    expect(0x4f9, "cmp r13, 1")
    expect(0x4fd, f"je {va+0x53a:#x}")
    expect(0x4ff, "cmp r13, 2")
    expect(0x503, f"jne {va+0x5fd:#x}")
    for tag, start in enumerate((0x56b, 0x53a, 0x509)):
        expect(start, "movzx ebx, byte ptr [rsp + 0x158]")
        expect(start+8, "mov rdi, qword ptr [rsp + 0x90]")
        call(start+16, ROW)
        expect(start+22, "movzx ecx, bl")
        expect(start+25, "lea rdi, [rsp + 0x10]")
        expect(start+30, "lea rdx, [rsp + 0x130]")
        expect(start+38, "mov rsi, rax")
        call(start+41, SLOTS[tag])
        check(got[SLOTS[tag]] == WRITERS[tag], "writer")
        if tag:
            expect(start+47, f"jmp {va+0x59a:#x}")
    expect(0x59a, "cmp word ptr [rsp + 0x10], 0x1a2")
    expect(0x5a1, f"jne {va+0x5ac:#x}")
    expect(0x5a3, "mov byte ptr [r14], 0xe")
    expect(0x5a7, f"jmp {va+0x94e:#x}")
    for at, dest, reg, off in [
        (0x5ac, 0x5b1, 0, 0x70), (0x5b6, 0x5bb, 0, 0x60),
        (0x5c0, 0x5c5, 0, 0x50), (0x5ca, 0x5ee, 0, 0x10),
        (0x5d0, 0x5e9, 1, 0x20), (0x5d5, 0x5e4, 2, 0x30),
        (0x5da, 0x5df, 3, 0x40),
    ]:
        mov = "movdqa" if off == 0x10 else "movaps"
        expect(at, f"{mov} xmm{reg}, xmmword ptr [rsp + {off:#x}]")
        expect(dest, f"{mov} xmmword ptr [r14 + {off:#x}], xmm{reg}")
    expect(0x5f8, f"jmp {va+0x94e:#x}")
    expect(0x5f4, "mov byte ptr [r14], 0xf")


for va, fde in CALLERS.items():
    data = body(va, 4040, fde)
    verify(va, data)
    print(f"{va:#x} registry={int.from_bytes(data[0x71:0x75], 'little'):#x} sha256={sha(data)} branches={data[0x4f4:0x509].hex()}")
    for tag, at in enumerate((0x594, 0x563, 0x532)):
        print(f"  +{tag} {va+at:#x} {data[at:at+6].hex()} -> {SLOTS[tag]:#x} -> {got[SLOTS[tag]]:#x}")
    for off in (0x71, 0x4fd, 0x56f, 0x565, 0x5f7):
        bad = bytearray(data)
        bad[off] ^= 1
        try:
            verify(va, bad)
        except ValueError:
            continue
        raise ValueError(f"accepted mutation at {va+off:#x}")
print("key=+0x58..+0x6c bool=+8 result=0x1a2->0x0e else 0x0f copy=112")
print("15/15 local corruptions rejected")

src = Path("src/node115-dex-registry-user-switch")
result = subprocess.run(["cargo", "+1.95.0", "test", "--workspace", "--locked", "--offline",
                         "-j1", "--target-dir", "work/target", "--manifest-path",
                         str(src / "Cargo.toml"), "--", "--test-threads=1"],
                        check=True, stdout=subprocess.PIPE, text=True)
tests = sorted(line for line in result.stdout.splitlines() if line.startswith("test ") and line.endswith(" ... ok"))
check(len(tests) >= 6, "Rust tests")
print("\n".join(tests))
