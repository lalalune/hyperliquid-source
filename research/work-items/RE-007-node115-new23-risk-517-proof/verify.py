#!/usr/bin/env python3
"""Static #115 snapshot-to-row evidence and offline Rust differential check."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    sys.exit("run without -O")
SOURCE = Path("src/node115-risk-spot-user-snapshot")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
print("node115", SHA, "capstone", cs.__version__)
elf = ELFFile(io.BytesIO(data))
text = elf.get_section_by_name(".text")
ro = elf.get_section_by_name(".rodata")
assert ro["sh_offset"] == ro["sh_addr"]
fdes = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
ins = {}
for start, end in [(0x296a390, 0x296cf96), (0x3bf5fc0, 0x3bf61ca),
                   (0x2348510, 0x23489e9), (0x421b2e0, 0x421b42b)]:
    assert fdes[start] == end
    pos = start - text["sh_addr"] + text["sh_offset"]
    body = data[pos:pos+end-start]
    block = {i.address: i for i in decoder.disasm(body, start)}
    assert sum(i.size for i in block.values()) == len(body)
    jumps = [i.operands[0].imm for i in block.values()
             if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
    assert all(j in block for j in jumps if start <= j < end)
    print("FDE", hex(start), hex(end), len(body), "direct jumps", len(jumps),
          hashlib.sha256(body).hexdigest())
    ins.update(block)
    if start == 0x3bf5fc0:
        old = Path("research/work-items/RE-007-i3916-risk-spot-user-snapshot/snapshot.bin").read_bytes()
        assert len(old) == len(body)
        diffs = [j for j, (x, y) in enumerate(zip(old, body)) if x != y]
        fields = {j+k for j in (77, 250, 329, 433, 512, 518) for k in range(4)}
        assert len(diffs) == 22 and set(diffs) <= fields
        print("prior snapshot.bin raw differences", diffs)


def require(address, expected):
    i = ins[address]
    assert i.mnemonic + " " + i.op_str == expected, (hex(address), i.mnemonic, i.op_str)
    print(hex(address), i.bytes.hex(), expected)


def rip(i):
    mem, = [o.mem for o in i.operands if o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP]
    return i.address + i.size + mem.disp


rela = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        if t == 8}
for a, dest in [(0x296a781, 0x3bf5fc0), (0x2348591, 0x421b2e0), (0x234886c, 0x421b2e0),
                (0x234859e, 0x3c07600), (0x2348879, 0x3c07600), (0x421b300, 0x3c087b0),
                (0x2348946, 0x1680c10), (0x2348955, 0x1680c10), (0x421b3fb, 0x1680c10)]:
    i = ins[a]
    assert i.mnemonic == "call" and rela[rip(i)] == dest and dest in fdes
    print(hex(a), i.bytes.hex(), "call via", hex(rip(i)), "->", hex(dest))

for a, op in {
    0x296a76e: "lea rdi, [rsp + 0x340]", 0x296a787: "mov r14, qword ptr [rsp + 0x340]",
    0x296a79c: "jne 0x296a7cf", 0x296a817: "shl rax, 4", 0x296a82c: "mov r8d, 2",
    0x296a835: "mov qword ptr [rsp + 0x4b8], r8", 0x296a889: "mov qword ptr [rsp + 0x500], rax",
    0x296a899: "lea rsi, [rsp + 0x4b8]", 0x296a8a1: "call 0x2348510",
    0x2348527: "cmp dword ptr [rsi], 2", 0x234855d: "lea rdx, [rax + 0x10]",
    0x2348564: "lea rdx, [rax + 8]", 0x2348572: "call 0x2388170",
    0x234857c: "mov r13, qword ptr [r14 + 0x48]", 0x2348580: "mov r12, qword ptr [rax]",
    0x2348583: "mov rbp, qword ptr [rdx]", 0x23485a4: "cmp r12, qword ptr [r13 + 0x28]",
    0x23485a8: "jae 0x234894e", 0x23485bb: "mov qword ptr [rbx], 0",
    0x23485f3: "mov rdx, rbp", 0x2348668: "movq xmm0, rdx",
    0x2348705: "mov qword ptr [r13 + 0x18], r12", 0x2348709: "movsd qword ptr [r13 + 0x20], xmm1",
    0x23487ec: "add rbx, 0x28", 0x2348845: "call 0x2388170",
    0x2348858: "mov r12, qword ptr [rax]", 0x234885b: "mov r14, qword ptr [rdx]",
    0x234887f: "cmp r12, qword ptr [r15 + 0x28]", 0x2348883: "jae 0x234893f",
    0x2348889: "movq xmm0, r14", 0x23487d0: "mov qword ptr [r13 + rbx - 8], r12",
    0x23487d5: "movsd qword ptr [r13 + rbx], xmm1",
    0x421b306: "movzx ecx, byte ptr [rsp + 0x10]",
    0x421b324: "mov rcx, 0xffffffffffffffff", 0x421b401: "mov rax, 0xffffffffffffffff",
    0x421b408: "jmp 0x421b321", 0x421b365: "test r14, r14",
    0x421b36a: "cmp r14, qword ptr [r15 + 0x28]", 0x421b36e: "jae 0x421b3f4",
    0x421b378: "imul rcx, r14, 0x158", 0x421b387: "je 0x421b3d1",
    0x421b30b: "cmp rcx, 1", 0x421b30f: "ja 0x421b365", 0x421b311: "mov eax, 0xa",
    0x421b316: "mul qword ptr [rsp + 8]", 0x421b31b: "jo 0x421b401",
    0x421b321: "add rax, rcx", 0x421b32b: "cmovae rcx, rax",
    0x421b368: "je 0x421b3b0", 0x421b37f: "mov r14, qword ptr [rax + rcx + 0x40]",
    0x421b389: "mov r12, qword ptr [rax + rcx + 0x38]",
    0x421b3c9: "mov dword ptr [rax], 0x43445355",
}.items():
    require(a, op)
assert rela[rip(ins[0x421b33f])] == 0x1689420
fmt = rip(ins[0x421b34b])
assert data[fmt:fmt+4] == b"\x01+\xc0\x00"
print("format", hex(fmt), data[fmt:fmt+4].hex(), "Display", hex(0x1689420))

for base, stride, field, unpack, sub, table, divide in [
    (0x2348675, 0x2348679, 0x2348688, 0x234866d, 0x2348680, 0x2348699, 0x23486a0),
    (0x23488b5, 0x23488b9, 0x23488c0, 0x234888e, 0x2348896, 0x23488d1, 0x23488d8),
]:
    require(base, "mov rax, qword ptr [" + ("r13" if base == 0x2348675 else "r15") + " + 0x20]")
    require(stride, "imul rcx, r12, 0x158")
    require(field, "movzx eax, byte ptr [rax + rcx + 0x49]")
    require(divide, "divsd xmm1, qword ptr [rcx + rax*8]")
    refs = [rip(ins[a]) for a in (unpack, sub, table)]
    assert refs == [0x451210, 0x450170, 0x7cab68]
    assert [ins[a].mnemonic for a in (unpack, sub, table)] == ["punpckldq", "subpd", "lea"]
    for a in (unpack, sub, field+5, field+9, field+13, table):
        i = ins[a]
        print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)
    assert [ins[field+k].mnemonic for k in (5, 9, 13)] == ["movapd", "unpckhpd", "addsd"]

# Reconstruct the two SIMD lanes directly from the referenced constant pool.
hi = struct.unpack_from("<II", data, refs[0])
bias = struct.unpack_from("<dd", data, refs[1])
divisors = struct.unpack_from("<256d", data, refs[2])
amounts = [0, 1, 2**32-1, 2**32, 2**53+1, 2**63, 2**64-1]


def quantity(n, divisor):
    lo, high = struct.unpack("<II", struct.pack("<Q", n))
    x, y = struct.unpack("<dd", struct.pack("<IIII", lo, hi[0], high, hi[1]))
    return ((x - bias[0]) + (y - bias[1])) / divisor


def check_object(raw):
    obj = ELFFile(io.BytesIO(raw))
    symbols = obj.get_section_by_name(".symtab")
    scale, = [s for s in symbols.iter_symbols() if "5scale17h" in s.name and s["st_info"]["type"] == "STT_FUNC"]
    code = obj.get_section(scale["st_shndx"])
    print("scale", code.data().hex())
    assert [i.mnemonic for i in decoder.disasm(code.data(), 0)] == [
        "movq", "punpckldq", "subpd", "movapd", "unpckhpd", "addsd", "movzx", "lea", "divsd", "ret"]
    rel = obj.get_section_by_name(".rela" + code.name)
    assert rel.num_relocations() == 3
    for r, addr, length in zip(rel.iter_relocations(), refs, (8, 16, 2048)):
        sym = symbols.get_symbol(r["r_info_sym"])
        sec = obj.get_section(sym["st_shndx"])
        assert (r["r_info_type"], r["r_addend"]) == (2, -4)
        start = sec["sh_offset"] + sym["st_value"]
        print("PC32", r["r_offset"], sym.name or sec.name, -4, "read", length, hex(addr))
        assert raw[start:start+length] == data[addr:addr+length], "pool mismatch"
    return start


harness = """
use spot_rows::*;
struct Ordinary;
impl Classes for Ordinary {
    fn pair_side(&self, _: u64) -> Option<(u64,bool)> { None }
    fn check_class(&self, _: u64) {}
}
fn main() {
    let tokens: Vec<_> = (0..=255).map(|decimals| Token { name: "T", decimals }).collect();
    for amount in AMOUNTS {
        let pairs = (0..256).map(|i| (i, amount));
        for input in [Map::Flat(pairs.clone().collect()), Map::Tree(pairs.collect())] {
            for row in rows(&input, &tokens, &Ordinary) {
                println!("{} {:016x}", row.index, row.quantity.to_bits());
            }
        }
    }
}
"""
os.environ["CARGO_BUILD_JOBS"] = "2"
rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
print(subprocess.check_output(rust[:2]+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    for src in ("main.rs", "lib.rs"):
        print(src, hashlib.sha256((SOURCE/"src"/src).read_bytes()).hexdigest())
    tests = subprocess.check_output(["cargo", "+1.95.0", "test", "--offline", "--locked",
        "--quiet", "--lib", "--manifest-path", SOURCE/"Cargo.toml", "--target-dir", root,
        "--", "--test-threads=1", "--format=pretty"], text=True)
    print(tests.split("finished in")[0].strip())
    subprocess.run(rust + ["--crate-type=lib", "--crate-name=spot_rows", "--emit=obj,link",
                          "--out-dir", root, SOURCE/"src/lib.rs"], check=True)
    raw = (root/"spot_rows.o").read_bytes()
    offset = check_object(raw)
    corrupt = bytearray(raw)
    corrupt[offset + 25*8] ^= 1
    try:
        check_object(corrupt)
    except AssertionError as error:
        assert str(error) == "pool mismatch"
        print("REJECT compiled divisor[25] low bit flipped")
    else:
        raise ValueError("accepted corrupt object")
    (root/"compare.rs").write_text("const AMOUNTS: [u64; 7] = " + str(amounts) + ";\n" + harness)
    subprocess.run(rust + ["--extern", f"spot_rows={root}/libspot_rows.rlib",
                           root/"compare.rs", "-o", root/"compare"], check=True)
    actual = subprocess.check_output([root/"compare"])
    expected = "".join(f"{i} {struct.pack('>d', quantity(n,d)).hex()}\n" for n in amounts
                       for _ in range(2) for i,d in enumerate(divisors)).encode()
    assert actual == expected
    print("rows", len(actual.splitlines()), "bit-exact", hashlib.sha256(actual).hexdigest())
