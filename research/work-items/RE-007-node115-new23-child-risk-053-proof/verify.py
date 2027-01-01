"""Static #115 evidence and an independent linked Rust check. Run from repo root."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

def _strict_object_pairs_262_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



PACKET = Path(__file__).parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALLER, PRODUCER, PEER = 0x4473D10, 0x3BEB390, 0x3914420
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(ok, label):
    if not ok:
        raise ValueError(label)


def rejects(label, fn):
    try:
        fn()
    except ValueError as err:
        check(str(err) == label, str(err))
        print("rejected", label)
        return
    raise ValueError("control accepted " + label)


def fde(frame, base, row):
    pos = int(row["fde_va"], 0) - base
    size, back, delta, length = struct.unpack_from("<IIiI", frame, pos)
    cie = pos + 4 - back
    check(base + cie == int(row["cie_va"], 0) and size >= 12, "CIE link")
    # These two z-augmentation layouts end in R=pcrel|sdata4.
    header = frame[cie + 4:cie + 25]
    check(header.startswith(bytes.fromhex("00000000017a5200017810011b")) or
          (header.startswith(bytes.fromhex("00000000017a504c5200017810079b"))
           and header[19:21] == b"\x1b\x1b"), "CIE encoding")
    start = base + pos + 8 + delta
    end = start + length
    check((start, end) == (int(row["start_va"], 0), int(row["end_va"], 0)), "FDE bounds")
    return start, end


def block(raw, start, spec):
    insns = list(MD.disasm_lite(raw, start))
    expected = [line.strip() for line in spec.splitlines() if line.strip()]
    for (pc, _, op, args), want in zip(insns, expected):
        check(f"{op} {args}".strip() == want, f"operand {pc:x}")
    check(len(insns) == len(expected) and sum(i[1] for i in insns) == len(raw),
          f"block extent {start:x}")


# Ordered decoded instructions, including both successors of each loop test.
ENTRY = """
push rbp
push r15
push r14
push r13
push r12
push rbx
sub rsp, 0x458
mov qword ptr [rsp + 0x108], r9
mov qword ptr [rsp + 0xf8], r8
mov qword ptr [rsp + 0x1a0], rcx
mov r15, rdx
mov r14, rsi
mov rbx, rdi
mov eax, dword ptr [rdx + 0x10]
mov dword ptr [rsp + 0x120], eax
movups xmm0, xmmword ptr [rdx]
movaps xmmword ptr [rsp + 0x110], xmm0
lea rdi, [rsi + 0x60]
lea rsi, [rsp + 0x110]
mov qword ptr [rsp + 0x2b0], rdi
call 0x4716be0
mov ecx, dword ptr [rip + 0x2089d82]
test ecx, ecx
mov qword ptr [rsp + 0x100], rbx
jne 0x4474829
test rax, rax
lea rcx, [rip + 0x2089cf0]
cmove rax, rcx
lea r9, [r14 + 0x148]
mov qword ptr [rsp + 8], r14
mov qword ptr [rsp], r14
lea rdi, [rsp + 0x50]
mov rsi, rax
mov qword ptr [rsp + 0xe8], r15
mov rdx, r15
mov ecx, 3
mov qword ptr [rsp + 0x2a8], r9
call 0x3beb390
mov rdi, qword ptr [rsp + 0x58]
mov rax, qword ptr [rsp + 0x60]
test rax, rax
je 0x44745b4
shl rax, 4
lea rax, [rax + rax*2]
cmp qword ptr [rsp + 0x1a0], 0
je 0x4474598
xor ecx, ecx
mov rdx, qword ptr [rsp + 0xf8]
jmp 0x4473e0d
nop
add rcx, 0x30
cmp rax, rcx
je 0x44745b4
cmp qword ptr [rdi + rcx], 0
je 0x4473e00
cmp qword ptr [rdi + rcx + 8], rdx
jne 0x4473e00
"""
CROSS = """
xor ecx, ecx
nop word ptr [rax + rax]
cmp qword ptr [rdi + rcx], 0
je 0x4473e1b
add rcx, 0x30
cmp rax, rcx
jne 0x44745a0
"""
DROP = """
mov rax, qword ptr [rsp + 0x50]
test rax, rax
je {}
shl rax, 4
lea rsi, [rax + rax*2]
xor edx, edx
call qword ptr [rip + {}]
"""
MISS = """
mov rcx, qword ptr [rsp + 0xe8]
mov eax, dword ptr [rcx + 0x10]
mov dword ptr [rbx + 0x12], eax
movups xmm0, xmmword ptr [rcx]
movups xmmword ptr [rbx + 2], xmm0
mov word ptr [rbx], 0x21
mov rax, qword ptr [rsp + 0x1a0]
mov qword ptr [rbx + 0x18], rax
mov rax, qword ptr [rsp + 0xf8]
mov qword ptr [rbx + 0x20], rax
mov rax, rbx
add rsp, 0x458
pop rbx
pop r12
pop r13
pop r14
pop r15
pop rbp
ret
"""


def target(elf):
    text = elf.get_section_by_name(".text")
    code, base = text.data(), text["sh_addr"]

    def read(a, b):
        return code[a-base:b-base]

    eh = elf.get_section_by_name(".eh_frame")
    frame = eh.data()
    wanted = {CALLER, PRODUCER, PEER, 0x442DB80, 0x4716BE0, 0x635DE30}
    ranges = {}
    with open("work/index/node-115-fde.tsv") as index:
        for row in csv.DictReader(index, delimiter="\t"):
            if int(row["start_va"], 0) in wanted:
                a, b = fde(frame, eh["sh_addr"], row)
                ranges[a] = b
                print(f"FDE {a:x}..{b:x} {b-a}")
    check(ranges.keys() == wanted and ranges[CALLER] == 0x44770E5, "ranges")
    with open("research/catalogue/byte-coverage.json") as src:
        windows = json.load(src, object_pairs_hook=_strict_object_pairs_262_2234)["windows"]
    for addr in (PEER, PRODUCER):
        w, = [w for w in windows if w["start"] == addr and w["target"] == "node115"]
        check(w["component"] == "risk" and w["end"] == ranges[addr] and
              hashlib.sha256(read(addr, ranges[addr])).hexdigest() == w["target_body_sha256"],
              "ownership")
        print(w["id"], "raw-diff", len(w["raw_difference_offsets"]),
              "outside-relocs", len(w["non_relocation_difference_offsets"]))
    overlaps = [w["id"] for w in windows if w["target"] == "node115"
                and w["start"] < ranges[CALLER] and CALLER < w["end"]]
    print("caller overlap", overlaps)
    for a, site in [(PEER, 0x3914520), (0x442DB80, 0x442DBC0), (CALLER, 0x4473DC4)]:
        edges = [p for p, _, op, arg in MD.disasm_lite(read(a, ranges[a]), a)
                 if op == "call" and arg == hex(PRODUCER)]
        check(edges == [site], "direct edge")
        print(f"{site:x} -> {PRODUCER:x}", read(site, site+5).hex())
    blocks = [
        (0x3BEB3A1, 0x3BEB3B4, """
        mov ebp, r8d
        mov r13d, ecx
        mov qword ptr [rsp + 0x28], rdx
        mov r12, rsi
        mov qword ptr [rsp + 0x78], rdi"""),
        (0x3BEB49A, 0x3BEB4AA, """
        lea rcx, [r14 + r14*2]
        shl rcx, 4
        mov qword ptr [rax + rcx], 0"""),
        (0x3BEB585, 0x3BEB59A, """
        lea rcx, [rbx + rbx*2]
        shl rcx, 4
        mov qword ptr [rax + rcx], 1
        mov qword ptr [rax + rcx + 8], r15"""),
        (0x3BEB685, 0x3BEB69B, """
        mov rcx, qword ptr [rsp + 0x20]
        mov rax, qword ptr [rsp + 0x78]
        mov qword ptr [rax + 0x10], rcx
        movups xmm0, xmmword ptr [rsp + 0x10]
        movups xmmword ptr [rax], xmm0"""),
        (CALLER, 0x4473E1B, ENTRY),
        (0x4473E1B, 0x4473E35, DROP.format("0x4473e35", "0x206b66b")),
        (0x4474598, 0x44745B4, CROSS),
        (0x44745B4, 0x44745CE, DROP.format("0x44745ce", "0x206aed2")),
        (0x44745CE, 0x4474615, MISS),
    ]
    for a, b, spec in blocks:
        block(read(a, b), a, spec)
        print(f"{a:x}..{b:x}", read(a, b).hex())
    # Check every captured local branch lands on an instruction boundary.
    starts = {pc for a, b, _ in blocks if a >= CALLER
              for pc, _, _, _ in MD.disasm_lite(read(a, b), a)}
    for a, b, _ in blocks:
        if a >= CALLER:
            for pc, _, op, arg in MD.disasm_lite(read(a, b), a):
                if op.startswith("j"):
                    check(int(arg, 0) in starts | {0x4474829, 0x4473E35}, f"branch {pc:x}")
    slot = 0x4473E35 + 0x206B66B
    check(slot == 0x44745CE + 0x206AED2, "shared slot")
    rela = elf.get_section_by_name(".rela.dyn").data()
    record, = [r for r in struct.iter_unpack("<QQq", rela) if r[0] == slot]

    def binding(raw):
        check(struct.unpack("<QQq", raw) == (slot, 8, 0x635DE30), "release relocation")

    raw = struct.pack("<QQq", *record)
    binding(raw)
    print(f"GOT {slot:x} RELATIVE -> {record[2]:x}", raw.hex())
    rejects("release relocation", lambda: binding(raw[:16] + bytes(8)))
    rejects("block extent 4474598", lambda: block(read(0x4474598, 0x44745B3), 0x4474598, CROSS))


def build(tmp):
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    rust += ["-O", "--edition=2021"]
    lib = tmp / "libstate.rlib"
    subprocess.run(rust + ["--crate-type=rlib", "--crate-name=state",
                           "src/node115-risk-deficit-scan/state/lib.rs", "-o", lib], check=True)
    args = rust + ["--extern", f"state={lib}", PACKET / "gate.rs"]
    obj = tmp / "gate.o"
    subprocess.run(args + ["--crate-type=lib", "--emit=obj", "-o", obj], check=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        idx = elf.get_section_index(".text.deficit_gate")
        code = elf.get_section(idx).data()
        reloc = [r for s in elf.iter_sections() if s["sh_type"] in ("SHT_RELA", "SHT_REL")
                 and s["sh_info"] == idx for r in s.iter_relocations()]
        calls = [pc for pc, _, op, _ in MD.disasm_lite(code, 0) if op == "call"]
        print("gate.o .text.deficit_gate", len(code), code.hex(), "relocs", len(reloc), "calls", calls)
        check(not calls and not reloc, "unexpected gate helpers")
    test = tmp / "test"
    subprocess.run(args + ["--test", "-o", test], check=True)
    result = subprocess.check_output([test, "--exact", "tests::from_child"], text=True)
    check("test tests::from_child ... ok" in result, "child test")
    print("test tests::from_child ... ok (4 producer sets x 3 selectors)")


if __name__ == "__main__":
    print("RE-007 #3916 node #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print("python3 research/work-items/RE-007-node115-new23-child-risk-053-proof/verify.py")
    with open("artifacts/node/115/hl-node", "rb") as binary:
        check(hashlib.sha256(binary.read()).hexdigest() == SHA, "target digest")
        binary.seek(0)
        target(ELFFile(binary))
    with tempfile.TemporaryDirectory(dir="work") as directory:
        build(Path(directory))
