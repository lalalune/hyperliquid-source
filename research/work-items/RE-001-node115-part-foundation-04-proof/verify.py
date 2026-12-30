"""Offline RE-001 #3906. Run from the repository root."""
import hashlib
import platform
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SRC = Path("src/node115-u128-binary64")
MASK = (1 << 64) - 1
BASE = 0x5c44b40
LEAF = 0x63f00d0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def function(image, fde, expected_start, expected_end):
    # Both records use the zR CIE with pcrel sdata4 encoding.
    length, back, delta, size = struct.unpack_from("<IIiI", image, fde)
    cie = fde + 4 - back
    require(cie == 0xca6ed8 and image[cie+8:cie+17] == b"\x01zR\0\x01\x78\x10\x01\x1b", "CIE")
    start = fde + 8 + delta
    require(length >= 13 and (start, start+size) == (expected_start, expected_end), "FDE")
    code = image[start-0x1000:start-0x1000+size]
    ins = {i.address: i for i in md.disasm(code, start)}
    require(sum(i.size for i in ins.values()) == size, "decode")
    pending, seen = [start], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM, "indirect jump")
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret") and pc+i.size != start+size:
            pending.append(pc+i.size)
    require(seen == ins.keys(), "unreachable instructions")
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) {size} bytes CFG {len(seen)} instructions",
          hashlib.sha256(code).hexdigest(), flush=True)
    return ins, code


def rip(i):
    require(i.operands[-1].mem.base == cs.x86.X86_REG_RIP, "RIP operand")
    return i.address + i.size + i.disp


def classify(ins, s):
    # Static case split at the early exits and the three edges to 0x5c44dd0.
    def imm(pc):
        return ins[pc].operands[-1].imm & MASK

    flags = s << 16
    scale = (flags >> imm(0x5c44b58)) & imm(0x5c44b5b)
    if not scale:
        return "direct", "-"
    n = imm(0x5c44ba2) if flags & imm(0x5c44b67) else imm(0x5c44b70)
    if scale == imm(0x5c44baa):
        return "scaled", n
    for test, factor, mask, cmp_pc in [
        (0x5c44bb3, 0x5c44bbc, 0x5c44bca, 0x5c44bd0),
        (0x5c44bdc, 0x5c44be5, 0x5c44bf3, 0x5c44bf9),
        (0x5c44c05, 0x5c44c0e, 0x5c44c1c, 0x5c44c22),
        (0x5c44c2e, 0x5c44c37, 0x5c44c4a, 0x5c44c50),
    ]:
        if flags & imm(test):
            n = (n & MASK) * imm(factor)
            if flags & imm(mask) == imm(cmp_pc):
                return "scaled", n
    if not flags & imm(0x5c44c58):
        return "c5f", "-"
    lo, hi = n & MASK, n >> 64
    a, b = imm(0x5c44c65), imm(0x5c44c88)
    cross = (hi*a + lo*b) & MASK
    upper = (lo*a >> 64) + cross
    if hi*a > MASK or hi or lo*b > MASK or upper > MASK:
        return "cb4", "-"
    if flags & imm(0x5c44cbd) != imm(0x5c44cc3):
        return "cc9", "-"
    return "scaled", (upper << 64) | (lo*a & MASK)


def oracle(ins):
    rows, counts = [], Counter()
    for s in range(256):
        edge, n = classify(ins, s)
        counts[edge] += 1
        if edge == "scaled":
            bits = struct.unpack("<Q", struct.pack("<d", float(n)))[0]
            rows.append(f"{s} {n:032x} {bits:016x}")
        else:
            rows.append(f"{s} " + ("direct" if edge == "direct" else "overflow"))
    return rows, counts


DRIVER = """
mod decimal_divisor;
use decimal_divisor::{decimal_divisor_path, DivisorPath::*};
fn main() {
    for s in 0..=255u32 {
        match decimal_divisor_path(s << 16) {
            Unscaled => println!("{s} direct"),
            Scaled { denominator, bits } => println!("{s} {denominator:032x} {bits:016x}"),
            Overflow => println!("{s} overflow"),
        }
    }
}
"""


def compare(expected):
    with tempfile.TemporaryDirectory(dir="work") as out:
        lib = Path(out) / "libnode115_u128_binary64.rlib"
        exe = Path(out) / "probe"
        for opt in ("0", "3"):
            rust = ["rustc", "+1.95.0", "--edition=2021", "-C", "opt-level="+opt]
            subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_u128_binary64",
                                   SRC/"lib.rs", "-o", lib], check=True)
            (Path(out)/"probe.rs").write_text(DRIVER)
            (Path(out)/"decimal_divisor.rs").write_bytes((SRC/"decimal_divisor.rs").read_bytes())
            subprocess.run(rust + [Path(out)/"probe.rs", "--extern", f"node115_u128_binary64={lib}", "-o", exe],
                           check=True)
            got = subprocess.check_output([exe], text=True).splitlines()
            require(len(got) == 256, "row count")
            errors = [(x, y) for x, y in zip(expected, got) if x != y]
            print("Rust opt", opt, "rows", len(got), "mismatches", len(errors), errors[:1], flush=True)
            require(not errors, "Rust mismatch")


def main():
    path = Path("artifacts/node/115/hl-node")
    image = path.read_bytes()
    require(hashlib.sha256(image).hexdigest() == SHA, "digest")
    print("RE-001 #3906 node #115", SHA, flush=True)
    print("python3 -B", Path(__file__).relative_to(Path.cwd()), flush=True)
    print(platform.python_version(), platform.machine(), "capstone", cs.__version__,
          "pyelftools", elftools.__version__, subprocess.check_output(
              ["rustc", "+1.95.0", "-V"], text=True).strip(), flush=True)
    print("lib.rs sha256", hashlib.sha256((SRC/"lib.rs").read_bytes()).hexdigest(), flush=True)
    print("decimal_divisor.rs sha256", hashlib.sha256((SRC/"decimal_divisor.rs").read_bytes()).hexdigest(), flush=True)
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        for section, bias in [(".text", 4096), (".eh_frame", 0)]:
            h = elf.get_section_by_name(section)
            require(h["sh_addr"] - h["sh_offset"] == bias, section)
        rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
    ins, code = function(image, 0xfde194, BASE, 0x5c44ddd)
    leaf, body = function(image, 0x103d4c8, LEAF, 0x63f0154)
    require(body == Path("research/work-items/RE-004-node115-u128-binary64/official-body.bin").read_bytes(),
            "qualified conversion body")
    panic, _ = function(image, 0xcc32b0, 0x1681dc0, 0x1681dd9)
    msg = rip(panic[0x1681dc7])
    require(image[msg:msg+33] == b"attempt to multiply with overflow", "overflow literal")
    print(hex(msg), image[msg:msg+33].decode(), flush=True)
    for pc, dst in [(0x5c44cea, 0x63efec0), (0x5c44d31, LEAF), (0x5c44dd7, 0x1681dc0)]:
        slot = rip(ins[pc])
        require(ins[pc].mnemonic == "call" and rel[slot] == dst, "call relocation")
        print(f"{pc:#x} -> {slot:#x} RELATIVE {dst:#x}", flush=True)
    for pc in [0x5c44c5f, 0x5c44cb4, 0x5c44cc9]:
        require(ins[pc].operands[0].imm == 0x5c44dd0, "overflow edge")
    for i in [*ins.values(), *leaf.values(), *panic.values()]:
        if i.address <= 0x5c44d41 or i.address >= 0x5c44dd0:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip(), flush=True)
    expected, counts = oracle(ins)
    print("edge counts", dict(counts), flush=True)
    for s in [0, 1, 19, 20, 23, 28, 29, 31, 32, 38, 39, 64, 96, 255]:
        print(expected[s], classify(ins, s)[0], flush=True)
    compare(expected)
    # Change only the high limb immediate after authentication and repeat analysis.
    corrupt = bytearray(code)
    corrupt[0x5c44c8a-BASE] ^= 1
    mutant = {i.address: i for i in md.disasm(bytes(corrupt), BASE)}
    altered, _ = oracle(mutant)
    mismatch = [s for s in range(256) if altered[s] != expected[s]]
    print("corrupt factor at 0x5c44c8a rejected for scales", mismatch, "sample", altered[32], flush=True)
    require(mismatch == list(range(32, 39)), "factor mutation escaped")


if __name__ == "__main__":
    main()
