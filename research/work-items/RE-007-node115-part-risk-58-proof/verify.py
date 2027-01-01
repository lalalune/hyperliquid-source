"""Offline RE-007 #115 caller projection and batch LSDA. Run at repo root."""
import hashlib
import os
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

assert __debug__, "requires assertion checks"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
target = Path("artifacts/node/115/hl-node")
assert hashlib.sha256(target.read_bytes()).hexdigest() == digest
print(digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
node = ELFFile(target.open("rb"))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def section(name):
    s = node.get_section_by_name(name)
    data = s.data()
    def read(a, n):
        i = a - s["sh_addr"]
        assert 0 <= i <= len(data) - n
        return data[i:i+n]
    return read


code = section(".text")
eh = section(".eh_frame")
table = section(".gcc_except_table")
slots = {0x64e79e0: 0x447f950, 0x64e4e78: 0x38d26a0, 0x64df4a0: 0x635de30}
for va, info, value in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data()):
    if va in slots:
        assert info == 8 and value == slots.pop(va)
        print("RELATIVE", hex(va), "->", hex(value))
assert not slots


def relative(a):
    return a + struct.unpack("<i", eh(a, 4))[0]


def frame(a, start, end):
    length, back = struct.unpack("<II", eh(a, 8))
    cie = a + 4 - back
    assert cie == 0x103d604 and eh(cie+8, 5) == b"\x01zPLR"
    assert eh(cie+23, 2) == b"\x1b\x1b" and length >= 17
    assert relative(a+8) == start and int.from_bytes(eh(a+12, 4), "little") == end-start
    assert eh(a+16, 1) == b"\x04"
    lsda = relative(a+17)
    print("FDE", hex(a), hex(start), hex(end), "LSDA", hex(lsda))
    decoded = list(md.disasm(code(start, end-start), start))
    assert decoded[-1].address + decoded[-1].size == end
    boundaries = {x.address for x in decoded}
    branches = [int(x.op_str, 16) for x in decoded
                if x.mnemonic.startswith("j") and x.op_str.startswith("0x")]
    local = [dest for dest in branches if start <= dest < end]
    assert set(local) <= boundaries
    print("instructions", len(decoded), "local direct branches", len(local))
    return lsda


def sites(data):
    assert data[0] == 255 and data[1] in (255, 155)
    i = 2
    def leb():
        nonlocal i
        v = 0
        for shift in range(0, 35, 7):
            byte = data[i]
            i += 1
            v |= (byte & 127) << shift
            if byte < 128:
                return v
        raise ValueError("oversized LSDA field")
    if data[1] != 255:
        leb()
    assert data[i] == 1
    i += 1
    size = leb()
    end = i + size
    rows = []
    while i < end:
        rows.append((leb(), leb(), leb(), leb()))
    assert i == end
    return rows


batch = 0x447f950
lsda = frame(0x12a5560, batch, 0x447fab8)
caller = 0x54d57b0
outer = frame(0x1354470, caller, 0x54db474)
frame(0x121e884, 0x38d26a0, 0x38d2788)
frame(0x126d028, 0x3dc44c0, 0x3dc466f)
frame(0x12aa968, 0x452aec0, 0x452b014)


def ins(a, expected):
    x = next(md.disasm(code(a, 15), a, count=1))
    got = x.mnemonic + " " + x.op_str
    print(hex(a), x.bytes.hex(), got)
    assert got == expected, (got, expected)
    return x


def indirect(a, slot):
    x = ins(a, f"call qword ptr [rip + {slot-a-6:#x}]")
    assert x.size == 6


for a, op in [
    (0x54d6a48, "mov r12, qword ptr [rbp + 0x10]"),
    (0x54d6a4f, "shl rax, 4"), (0x54d6a53, "test r12, r12"),
    (0x54d6a60, "je 0x54d6ac5"),
    (0x54d6a62, "mov r15, qword ptr [rbp + 8]"),
    (0x54d6a8b, "mov r14, r12"),
    (0x54d6aaf, "dec r14"),
    (0x54d6ac5, "mov eax, 8"), (0x54d6a84, "mov r13, qword ptr [rip + 0x100e3ed]"),
    (0x54d6a90, "mov rbp, qword ptr [r15 + 0x110]"), (0x54d6a97, "mov rdi, r15"),
    (0x54d6a9a, "call r13"), (0x54d6a9d, "mov qword ptr [rbx - 8], rbp"),
    (0x54d6aa1, "mov qword ptr [rbx], rax"), (0x54d6aa4, "add rbx, 0x10"),
    (0x54d6aa8, "add r15, 0x120"), (0x54d6ab2, "jne 0x54d6a90"),
    (0x54d6aca, "mov qword ptr [rsp + 0x570], r12"),
    (0x54d6ad2, "mov r15, rax"),
    (0x54d6ad5, "mov qword ptr [rsp + 0x578], rax"),
    (0x54d6add, "mov qword ptr [rsp + 0x580], r12"),
    (0x54d6ba3, "lea rcx, [r13 + 0x4c8]"), (0x54d6bcb, "call 0x38b7320"),
    (0x54d6bee, "lea rdx, [rsp + 0x570]"), (0x54d6bf6, "mov rdi, r13"),
    (0x38d26aa, "lea rsi, [rdi + 0xa8]"), (0x38d26b1, "lea rdi, [rsp + 0x18]"),
    (0x38d26b6, "mov rdx, rbx"),
    (0x38d26b9, "call 0x46df5c0"),
    (0x38d26be, "mov rax, qword ptr [rsp + 0x18]"),
    (0x38d26c3, "mov rcx, qword ptr [rsp + 0x20]"),
    (0x38d26c8, "mov qword ptr [rsp + 0x28], 0"),
    (0x38d26d1, "mov qword ptr [rsp + 0x30], 2"),
    (0x38d26df, "mov qword ptr [rsp + 0x40], rax"),
    (0x38d26e9, "mov qword ptr [rsp + 0x50], rcx"),
    (0x38d26f1, "lea rsi, [rsp + 0x28]"),
    (0x38d26f6, "call 0x3dc44c0"),
    (0x3dc44e5, "add rdx, 0x18"), (0x3dc44f4, "jb 0x3dc4582"),
    (0x3dc4500, "mov r15, qword ptr [rdx]"),
    (0x3dc4503, "add rdx, 0x10"),
    (0x3dc4507, "test r15, r15"), (0x3dc450a, "je 0x3dc44f0"),
    (0x3dc4520, "mov qword ptr [rax], r15"),
    (0x3dc45d0, "mov rbp, qword ptr [rdx]"),
    (0x3dc45d3, "test rbp, rbp"), (0x3dc45d6, "jne 0x3dc45f0"),
    (0x3dc461e, "mov qword ptr [rax + r14*8], rbp"),
    (0x38d26fb, "mov rbx, qword ptr [rbx + 0x108]"),
    (0x38d270b, "jne 0x38d2716"),
    (0x38d2710, "call qword ptr [rip + 0x2c1662a]"),
    (0x38d271b, "mov qword ptr [rax + r14*8], rbx"), (0x38d271f, "inc r14"),
    (0x38d272c, "mov rsi, r14"),
    (0x38d272f, "call 0x452aec0"), (0x38d2734, "mov r14, rax"),
    (0x452af0c, "cmp rbx, 1"), (0x452af48, "cmp rbx, 0x15"),
    (0x452af77, "cmp rsi, r8"), (0x452af7a, "jae 0x452af63"),
    (0x452afbe, "test bl, 1"), (0x452afc1, "jne 0x452af17"),
    (0x452af1b, "mov r15, qword ptr [r14 + rbx*4]"),
    (0x452afe2, "and rcx, rax"), (0x452afe5, "xor r15, rax"),
    (0x452afe8, "shr r15, 1"), (0x452afeb, "add r15, rcx"),
    (0x38d2751, "test r14, r14"), (0x38d2754, "cmovne rbx, r14"),
    (0x38d2758, "mov rax, rbx"),
]:
    ins(a, op)
for a in [0x2bf42d6, 0x54d0f22, 0x54d6bf9]:
    indirect(a, 0x64e79e0)

# Use the last byte of each call (return IP minus one).
for ip, pad in [(0x54d6bcf, 0x54dae6c), (0x54d6bfe, 0x54dab1c)]:
    matches = [(caller+p, h) for s, n, p, h in sites(table(outer, 2048))
               if s <= ip-caller < s+n]
    assert matches == [(pad, 0)]
    print("caller cleanup", hex(ip), hex(pad))
ins(0x54dae6f, "test r12, r12")
ins(0x54dae72, "je 0x54dafea")
ins(0x54dae78, "mov rdi, r15")
ins(0x54dae7b, "jmp 0x54dafdd")
indirect(0x54dafe4, 0x64df4a0)
ins(0x54dab1f, "jmp 0x54dafea")

crate = "src/node115-risk-average-samples/Cargo.toml"
build = Path("work/build58").resolve()
env = dict(os.environ, CARGO_TARGET_DIR=str(build), CARGO_BUILD_JOBS="2",
           RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                "--manifest-path", crate, "--bin", "hl_avs_bin"], check=True, env=env)
objects = []
for path in sorted((build/"release/deps").glob("hl_avs_bin-*.hl_avs_l1-*.rcgu.o")):
    # Cargo test saves another ThinLTO unit with the same symbol.
    binary = path.with_name(path.name.split(".")[0])
    if not binary.exists() or not binary.samefile(build/"release/hl_avs_bin"):
        continue
    obj = ELFFile(path.open("rb"))
    for sec in obj.iter_sections():
        if sec.name.startswith(".text.") and sec.name.endswith("11add_samples"):
            objects.append((obj, sec))
(obj, sec), = objects
suffix = sec.name[5:]
body = sec.data()
built = obj.get_section_by_name(".gcc_except_table"+suffix).data()
print("built text", body.hex())
assert body == (Path(__file__).parent.parent/"RE-007-node115-risk-average-samples/bodies.bin").read_bytes()
expected = [(0xdf, 4, "5entry", 0x3cd4600), (0xe7, 4, "10or_default", 0x3f15ab0),
            (0x10f, 4, "6update", 0x4525f90), (0x12e, 9, "_rjem_sdallocx", 0x64df4a0),
            (0x15c, 9, "_rjem_sdallocx", 0x64df4a0), (0x164, 4, "_Unwind_Resume", 0x63f0a50)]
raw = code(batch, 360)
mask = set()
refs = {}
for name in [".rela"+sec.name, ".rela.eh_frame"]:
    rel = obj.get_section_by_name(name)
    for r in rel.iter_relocations():
        sym = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        label = sym.name or obj.get_section(sym["st_shndx"]).name
        off, kind, add = r["r_offset"], r["r_info_type"], r["r_addend"]
        if name == ".rela.eh_frame":
            if label not in [sec.name, ".gcc_except_table"+suffix]:
                continue
            assert kind == 2 and add == 0
            refs[label] = off
        else:
            pos, typ, tail, addr = expected.pop(0)
            assert (off, kind, add) == (pos, typ, -4) and label.endswith(tail)
            assert batch+off+4+struct.unpack_from("<i", raw, off)[0] == addr
            mask.update(range(off, off+4))
            if kind == 9:
                indirect(batch+off-2, addr)
            else:
                ins(batch+off-1, f"call {addr:#x}")
        print(name.split("._")[0], hex(off), "type", kind, "add", add, label)
pc = refs[sec.name]
assert refs[".gcc_except_table"+suffix] == pc+9
assert obj.get_section_by_name(".eh_frame").data()[pc+4:pc+9] == struct.pack("<IB", 360, 4)
diff = [i for i in range(360) if body[i] != raw[i]]
assert not expected and len(body) == 360 and len(diff) == 23 and set(diff) <= mask
print("text raw differences", diff, "outside relocations 0")
observed = table(lsda, len(built))
print("LSDA built", built.hex(), "target", observed.hex())
assert len(built) == 16
assert sites(built) == [(0xe3, 8, 0x141, 0), (0xeb, 0x7d, 0, 0)]
print("built rows", sites(built), "raw LSDA differences", [i for i in range(16) if built[i] != observed[i]])


def cleanup(data):
    rows = sites(data)
    if rows != [(0xd0, 0x43, 0x141, 0), (0x113, 0x55, 0, 0)]:
        raise ValueError("unexpected protected range or landing pad")
    return rows


print("rows", cleanup(observed))
ins(batch+0x141, "mov rbx, rax")
ins(batch+0x149, "je 0x447fab0")
ins(batch+0x14f, "shl rsi, 4")
bad = bytearray(observed)
bad[7] ^= 1
try:
    cleanup(bad)
except ValueError as error:
    print("corrupt LSDA rejected", bad.hex(), str(error))
else:
    raise AssertionError("accepted changed landing pad")
