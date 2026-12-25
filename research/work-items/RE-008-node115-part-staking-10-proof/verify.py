"""Static #115 decoder / staking boundary and independent Rust comparison."""
import hashlib
import io
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("checks require assertions")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == sha
elf = ELFFile(io.BytesIO(data))
print("node115", sha, "capstone", cs.__version__, "pyelftools", elftools.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    off, = elf.address_offsets(va, size)
    return data[off:off + size]


ends = {0x2046db0: 0x2048552, 0x2632a30: 0x2632a8b, 0x2bd6140: 0x2bd8476,
        0x55f99b0: 0x55faa79, 0x58c07d0: 0x58c08b8}
ins = {}
for f in eh_frame_records(data)[1]:
    a, b = f["start"], f["end"]
    if a not in ends:
        continue
    assert ends.pop(a) == b
    body = read(a, b-a)
    seq = list(md.disasm(body, a))
    assert seq[-1].address + seq[-1].size == b
    ins.update((i.address, i) for i in seq)
    print("FDE", hex(a), hex(b), len(seq), hashlib.sha256(body).hexdigest())
assert not ends


def check(pc, expected):
    i = ins[pc]
    actual = i.mnemonic + " " + i.op_str
    assert actual == expected, (hex(pc), actual, expected)
    print(f"{pc:x} {i.bytes.hex()} {actual}")


# Successful third and fourth sequence elements, plus short/error edges.
for pc, op in [
    (0x2046dc1, "mov r12, rdi"), (0x2046dc7, "cmp eax, 0x14"),
    (0x2046dd3, "je 0x2046e78"), (0x2046ebb, "mov r13, r12"),
    (0x204708e, "movzx eax, byte ptr [r14 + 0x40]"),
    (0x20470d0, "call 0x211f110"), (0x20470da, "cmp al, 9"),
    (0x20470dc, "jne 0x2048093"), (0x20470e2, "lea rax, [rsp + 0x31]"),
    (0x20470e7, "mov ecx, dword ptr [rax + 0x10]"),
    (0x20470ea, "mov dword ptr [rsp + 0x140], ecx"),
    (0x20470f1, "movups xmm0, xmmword ptr [rax]"),
    (0x20470f4, "movaps xmmword ptr [rsp + 0x130], xmm0"),
    (0x2047101, "cmp rbx, 3"), (0x2047105, "je 0x2046ed9"),
    (0x204711a, "movzx eax, byte ptr [r14 + 0x60]"),
    (0x2047127, "movups xmm0, xmmword ptr [r14 + 0x61]"),
    (0x2047136, "movups xmmword ptr [rsp + 0x11], xmm0"),
    (0x2047147, "mov byte ptr [rsp + 0x10], al"),
    (0x204714b, "lea rdi, [rsp + 0x30]"), (0x2047150, "lea rsi, [rsp + 0x10]"),
    (0x2047155, "call 0x2632a30"),
    (0x2632a38, "cmp byte ptr [rsi], 0"), (0x2632a3b, "jne 0x2632a58"),
    (0x2632a3d, "movzx eax, byte ptr [rsi + 1]"),
    (0x2632a41, "mov byte ptr [rbx + 1], al"), (0x2632a44, "mov byte ptr [rbx], 9"),
    (0x204715a, "movzx eax, byte ptr [rsp + 0x30]"),
    (0x204715f, "movzx ecx, byte ptr [rsp + 0x31]"),
    (0x2047164, "cmp al, 9"), (0x2047166, "jne 0x2048044"),
    (0x2048060, "jmp 0x2046eef"), (0x2047171, "cmp rbx, 4"),
    (0x2047175, "je 0x2046ed9"), (0x2046eea, "call 0x17fbb40"),
    (0x2046eef, "mov byte ptr [r13 + 0x3d], 2"),
    (0x204717b, "mov byte ptr [rsp + 0xf], cl"),
    (0x20471d2, "call 0x2123f90"), (0x20471de, "jne 0x204832a"),
    (0x2047218, "movaps xmm0, xmmword ptr [rsp + 0x130]"),
    (0x2047220, "movups xmmword ptr [r13 + 0x28], xmm0"),
    (0x2047225, "mov ecx, dword ptr [rsp + 0x140]"),
    (0x204722c, "mov dword ptr [r13 + 0x38], ecx"),
    (0x204723c, "mov byte ptr [r13 + 0x3c], al"),
    (0x2047240, "movzx eax, byte ptr [rsp + 0xf]"),
    (0x2047245, "mov byte ptr [r13 + 0x3d], al"),
    (0x204725e, "cmp rbx, 5"), (0x2047262, "jne 0x20483b6"),
    (0x20483e2, "call 0x17fbb40"), (0x20483e7, "cmp byte ptr [rsp + 0x10], 9"),
    (0x20483fc, "movups xmmword ptr [r13 + 0x10], xmm1"),
    (0x2048401, "movups xmmword ptr [r13], xmm0"), (0x204840b, "jmp 0x2047268"),
    (0x20483ec, "je 0x2047268"), (0x2048406, "mov byte ptr [r13 + 0x3d], 2"),
    (0x2bd6d64, "lea rdi, [rsp + 0x20]"), (0x2bd6d77, "call 0x2046db0"),
    (0x2bd6d7c, "lea rax, [rbx + 8]"), (0x2bd6d80, "cmp byte ptr [rsp + 0x5d], 2"),
    (0x2bd6d85, "je 0x2bd8127"), (0x2bd8131, "jmp 0x2bd8367"),
    (0x2bd836e, "mov eax, 0xe2"), (0x2bd6dae, "mov eax, 0x91"),
    (0x2bd6db3, "jmp 0x2bd8373"), (0x2bd8373, "mov qword ptr [rbx], rax"),
    (0x55f9a08, "mov rax, qword ptr [r12]"), (0x55f9a0c, "sub rax, 0x86"),
    (0x55f9a22, "movsxd rcx, dword ptr [rax + rcx*4]"),
    (0x55f9a26, "add rcx, rax"), (0x55f9a29, "jmp rcx"),
    (0x55f9efe, "add r12, 8"), (0x55f9f07, "mov rsi, r12"),
    (0x55f9f10, "call 0x58c07d0"), (0x58c07db, "cmp byte ptr [rsi + 0x3d], 0"),
    (0x58c07df, "je 0x58c0871"), (0x58c0815, "call qword ptr [rip + 0xc27265]"),
    (0x58c089a, "call 0x5611bd0"),
]:
    check(pc, op)

# Validate transfer of all four lanes, including the key tail and flag.
for n in range(4):
    load = ins[0x2bd6d8b + 5*n]
    store = ins[0x2bd6dab - 4*n]
    assert load.mnemonic == store.mnemonic == "movups"
    assert load.operands[0].reg == store.operands[1].reg
    assert load.reg_name(load.operands[1].mem.base) == "rsp"
    assert store.reg_name(store.operands[0].mem.base) == "rax"
    assert load.operands[1].mem.disp - 32 == store.operands[0].mem.disp == n*16
    print("lane", n, load.bytes.hex(), store.bytes.hex())
for pc in (0x58c07ec, 0x58c0871):
    check(pc, "mov eax, dword ptr [rsi + 0x38]")
    check(pc+7, "movups xmm0, xmmword ptr [rsi + 0x28]")


def rip(pc):
    i = ins[pc]
    return pc + i.size + i.operands[-1].mem.disp


table = rip(0x55f9a1b)
index = ins[0x2bd6dae].operands[1].imm - ins[0x55f9a0c].operands[1].imm
entry = read(table + 4*index, 4)


def route(cell):
    dest = table + struct.unpack("<i", cell)[0]
    assert dest == 0x55f9efe, hex(dest)
    return dest


print("router", hex(table), index, entry.hex(), hex(route(entry)))
bad = bytearray(entry)
bad[0] ^= 1
try:
    route(bad)
except AssertionError as e:
    print("corrupt signed table entry rejected", bad.hex(), e)
else:
    raise AssertionError("accepted corrupt route")

slot = rip(0x58c0815)
rel, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
        if r["r_offset"] == slot]
assert (rel["r_info_type"], rel["r_addend"]) == (8, 0x469fe90)
print("R_X86_64_RELATIVE", hex(slot), hex(rel["r_addend"]))

# Real crate + adapter compiled separately to preserve the prior packet's lib.rs.
src = Path("src/node115-link-staking-logical-state/src")
out = Path("work/staking10")
out.mkdir(parents=True, exist_ok=True)
crate = "node115_link_staking_logical_state"
rlib = out / f"lib{crate}.rlib"
obj = out / "decoded.o"
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
flags = rust + ["--edition=2024", "--crate-type=lib", "-O", "--target=x86_64-unknown-linux-gnu"]
subprocess.run(flags + ["--crate-name", crate, src/"lib.rs", "-o", rlib], check=True)
subprocess.run(flags + ["--extern", f"{crate}={rlib}", "--emit=obj",
                        src/"decoded.rs", "-o", obj], check=True)
with obj.open("rb") as f:
    o = ELFFile(f)
    sec, = [s for s in o.iter_sections() if s.name.startswith(".text.") and "apply_decoded" in s.name]
    print(sec.name, sec.data().hex())
    rela = o.get_section_by_name(".rela" + sec.name)
    r, = rela.iter_relocations()
    name = o.get_section(rela["sh_link"]).get_symbol(r["r_info_sym"]).name
    assert crate + "5apply17h" in name
    assert (r["r_info_type"], r["r_addend"]) == (9, -4)
    print(hex(r["r_offset"]), "R_X86_64_GOTPCREL", name, r["r_addend"])
    compiled = list(md.disasm(sec.data(), 0))
    assert [i.address + 2 for i in compiled if i.mnemonic == "call"] == [r["r_offset"]]
    reads = sorted((op.mem.disp, op.size) for i in compiled for op in i.operands
                   if op.type == cs.CS_OP_MEM and i.reg_name(op.mem.base) == "rsi")
    assert reads == [(40, 16), (56, 4), (61, 1)]
    print("adapter RSI reads", reads)

for profile in ([], ["--release"]):
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2", "--target-dir",
           str(out), "--manifest-path", str(src.parent/"Cargo.toml")] + profile
    print(*cmd)
    result = subprocess.check_output(cmd, text=True)
    passed = sorted(x for x in result.splitlines() if x.startswith("test ") and x.endswith(" ... ok"))
    assert len(passed) >= 5
    print(*passed, sep="\n")

# Counterfactual: apply the wrapper's raw nonzero rule before checking the decoder.
mut = out / "mutant"
mut.mkdir(exist_ok=True)
source = (src/"decoded.rs").read_text()
guard = "2 => return None,"
assert source.count(guard) == 1
(mut/"decoded.rs").write_text(source.replace(guard, ""))
test = (src.parent/"tests/decoded.rs").read_text()
(mut/"case.rs").write_text(test.replace("../src/decoded.rs", "decoded.rs"))
subprocess.run(rust + ["--edition=2024", "--test", "--extern", f"{crate}={rlib}",
                       mut/"case.rs", "-o", mut/"case"], check=True)
failure = subprocess.run([mut/"case", "--test-threads=1"], capture_output=True, text=True)
assert failure.returncode == 101 and "1 passed; 1 failed" in failure.stdout
assert "left: Some(Outcome { result: Ok(())" in failure.stdout and "right: None" in failure.stdout
print("removed decoder guard: exit 101, 1 passed, 1 failed, observed Some(Ok) instead of None")
