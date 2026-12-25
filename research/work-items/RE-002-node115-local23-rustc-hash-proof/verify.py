"""Offline RE-002 #3929. Run from the checkout root with Python assertions enabled."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RSI
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")

packet = Path(__file__).parent
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-002 #3929 node115", sha(node))
elf = ELFFile(io.BytesIO(node))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(name, va, size):
    s = elf.get_section_by_name(name)
    delta = va - s["sh_addr"]
    assert 0 <= delta <= s["sh_size"] - size
    pos = s["sh_offset"] + delta
    return node[pos:pos + size]


def body(fde, va, size, cie=0xca6ed8):
    _, back, rel, n = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    assert fde + 4 - back == cie
    header = read(".eh_frame", cie, 32)
    assert header[4:9] == bytes(4) + b"\x01"
    assert header[16 if cie == 0xca6ed8 else 24] == 0x1b
    assert (fde + 8 + rel, n) == (va, size)
    print("FDE", hex(fde), hex(va), n)
    return read(".text", va, n)


def trace(code, base, start, end):
    ins = list(md.disasm(code, base))
    assert ins[-1].address + ins[-1].size == base + len(code)
    rows = {i.address: i for i in ins}
    assert start in rows and end in rows
    for i in ins:
        if start <= i.address < end:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return rows


put = body(0xf35390, 0x4ef8240, 509)
take = body(0xf35524, 0x4ef8e20, 414)
for fde, base, size, start, site, end, dest in [
    (0x13139c8, 0x4fbb4c0, 362, 0x4fbb535, 0x4fbb560, 0x4fbb56d, 0x4ef8240),
    (0x1313b6c, 0x4fbc3c0, 465, 0x4fbc43f, 0x4fbc480, 0x4fbc49f, 0x4ef8e20),
]:
    rows = trace(body(fde, base, size, 0x103d604), base, start, end)
    assert rows[site].mnemonic == "call" and rows[site].operands[0].imm == dest

helper = body(0xf35780, 0x4efb270, 1450)
rows = trace(helper, 0x4efb270, 0x4efb36d, 0x4efb3c0)
assert rows[0x4efb303].operands[1].imm == 0x13198a2e03707344
assert rows[0x4efb3bc].operands[1].imm == 20
trace(take, 0x4ef8e20, 0x4ef8fab, 0x4ef8fbb)
trace(put, 0x4ef8240, 0x4ef83df, 0x4ef83fb)
assert 0x64eba10 == struct.unpack_from("<i", put, 470)[0] + 0x4ef841a
rela = elf.get_section_by_name(".rela.dyn").data()
assert [(info, add) for slot, info, add in struct.iter_unpack("<QQq", rela)
        if slot == 0x64eba10] == [(8, 0x4efb270)]
assert 0x4ef83cf + struct.unpack_from("<i", put, 394)[0] == 0x450790
constant = read(".rodata", 0x450790, 16)
print("PC32 0x450790", constant.hex(), "GOTPCREL 0x64eba10 RELATIVE 0x4efb270")


def build(ver):
    lib = Path("src/node115-base/vendor/rustc-hash-" + ver + "/src/lib.rs")
    print("lib", ver, sha(lib.read_bytes()))
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--target", "x86_64-unknown-linux-gnu", "-O"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        rlib = tmp + "/librustc_hash.rlib"
        obj = tmp + "/probe.o"
        subprocess.run(cmd + ["--crate-type", "rlib", "--crate-name", "rustc_hash",
                              "--cfg", 'feature="std"', lib, "-o", rlib], check=True)
        subprocess.run(cmd + ["--crate-type", "lib", "--emit=obj", packet / "probe.rs",
                              "--extern", "rustc_hash=" + rlib, "-o", obj], check=True)
        o = ELFFile(io.BytesIO(Path(obj).read_bytes()))
        assert o.get_section_by_name(".rela.text.take") is None
        rel = o.get_section_by_name(".rela.text.put")
        syms = o.get_section(rel["sh_link"])
        fields = []
        for r in rel.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            fields.append((r["r_offset"], r["r_info_type"], r["r_addend"]))
            if r["r_info_type"] == 2:
                pos = sym["st_value"]
                assert o.get_section(sym["st_shndx"]).data()[pos:pos+16] == constant
            else:
                assert "reserve_rehash" in sym.name
        assert fields == [(394, 2, -5), (470, 9, -4)]
        return [o.get_section_by_name(".text." + n).data() for n in ("put", "take")]


# Symbolic straight-line x86-64. Sort only commutative operand pairs.
def pair(op, a, b):
    return (op, *sorted([a, b], key=repr))


def expression(data, lo, hi, out):
    regs = {}
    ins = list(md.disasm(data[lo:hi], lo))
    assert ins[-1].address + ins[-1].size == hi
    for i in ins:
        dst = i.reg_name(i.operands[0].reg)
        assert i.operands[0].type == X86_OP_REG and i.operands[0].size == 8
        if i.mnemonic == "mul":
            product = pair("wide", regs["rax"], regs[dst])
            regs["rax"], regs["rdx"] = ("low", product), ("high", product)
            continue
        src = i.operands[1]
        if src.type == X86_OP_MEM:
            assert src.mem.base == X86_REG_RSI and not src.mem.index and src.size == 8
            val = ("key", src.mem.disp)
        elif src.type == X86_OP_IMM:
            val = src.imm % (1 << 64)
        else:
            assert src.type == X86_OP_REG
            val = regs[i.reg_name(src.reg)]
        if i.mnemonic == "movabs":
            regs[dst] = val
        elif i.mnemonic == "rol":
            regs[dst] = ("rol", regs[dst], val)
        else:
            assert i.mnemonic in ("imul", "xor")
            regs[dst] = pair(i.mnemonic, regs[dst], val)
    return regs[out]


print("probe", sha((packet / "probe.rs").read_bytes()))
a = build("2.1.0")
assert a == build("2.1.0")
b = build("2.1.1")
common = None
for name, target, src, alt, lo, hi, reg in [
    ("put", put, a[0], b[0], 11, 90, "r15"),
    ("take", take, a[1], b[1], 2, 81, "r8"),
]:
    print(name, len(target), "target", sha(target), "object text", sha(src))
    assert len(target) == len(src)
    diff = [i for i, (x, y) in enumerate(zip(target, src)) if x != y]
    print("raw equal", len(src)-len(diff), "diff", diff)
    assert (sha(target), sha(src)) == {
        "put": ("b0704608ecaf85de481bef93f6338f7ceb6c561b0436453a0dd0f0b862830195",
                "c293d6247109af47404778d34ba9263cab65f6c63292a0136dbfcd06f466b219"),
        "take": ("b12e739549506eb5e5aeb78a912172f1ee6366497156b1fca74a0c2555998784",
                 "775f9b6fc5100a520f9cdf603e466db66423357d885aca98f6124a1a9e788716")
    }[name]
    assert [i for i in diff if not lo <= i < hi] == (
        [*range(394,398), *range(470,474)] if name == "put" else [])
    h = expression(target, lo, hi, reg)
    assert h == expression(src, lo, hi, reg) and h[2] == 20
    assert common is None or h == common
    common = h
    assert expression(alt, lo, hi, reg) == ("rol", h[1], 26)
    bad = bytearray(target)
    bad[hi-1] ^= 1
    assert expression(bad, lo, hi, reg) != h
    print("hash target", target[lo:hi].hex())
    print("hash object", src[lo:hi].hex())
    print(reg, "2.1.0 equivalent, 2.1.1 rol26 rejected, corrupt rol21 rejected")
print("PASS")
