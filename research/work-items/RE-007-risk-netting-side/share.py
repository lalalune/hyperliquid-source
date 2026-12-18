"""RE-007 #3916. Inspect the proportional close in the full netting transition."""
from collections import Counter
from fractions import Fraction
from io import BytesIO
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

import reader
from joined import MOVE, RUST, decode, dependencies, elf, need

HERE = Path(__file__).parent
LO, HI = -(1 << 63), (1 << 63) - 1
# ET_REL field offset, original instruction VA, operand VA, bytes of data.
FIELDS = [(0x10d, 0x448bd33, 0x451210, 16), (0x115, 0x448bd3b, 0x450170, 16),
          (0x162, 0x448bd88, 0x459808, 8), (0x174, 0x448bd9a, 0x459360, 8),
          (0x210, 0x448be54, 0x459360, 8), (0x221, 0x448be65, 0x458e50, 8)]
BRANCHES = [(0x158, 0x448bd82, "jg", 0x218, 0x448be60),
            (0x16a, 0x448bd94, "ja", 0x208, 0x448be50),
            (0x178, 0x448bda2, "ja", 0x208, 0x448be50),
            (0x182, 0x448bdac, "jmp", 0x218, 0x448be60)]


def build(folder, deps):
    src = reader.source(folder)
    path = folder / "math.rs"
    before = path.read_text()
    path.write_text(before[:before.index("#[inline(always)]\nfn allocate")] +
                    (HERE / "share.rs").read_text() + before[before.index("#[inline(never)]"):])
    subprocess.run(RUST + deps + [src, "--out-dir", folder], check=True)
    rows, _ = reader.bind_archive(folder / "libside.a")
    return rows[MOVE]


def inspect(t, row, raw):
    _, code, refs, frame, data = row
    need(len(code) == frame["range"] == 3494 and len(refs) == 58, "built extent")
    src, dst = decode(code), decode(raw)
    obj = ELFFile(BytesIO(data))
    table = obj.get_section_by_name(".symtab")
    need([r["offset"] for r in refs[:6]] == [f[0] for f in FIELDS], "field order")
    names = {}
    for r, (pos, pc, va, size) in zip(refs[:6], FIELDS, strict=True):
        symbol, = table.get_symbol_by_name(r["symbol"])
        section = obj.get_section(symbol["st_shndx"])
        off = symbol["st_value"]
        literal = section.data()[off:off+size]
        need(names.setdefault(symbol.name, va) == va and literal == elf.rodata(t, va, size), "constant")
        need((r["addend"], r["width"], r["kind"]) == (-4, 4, 2) and code[pos:pos+4] == bytes(4), "PC32")
        x, = [i for i in src.values() if i.address + i.size == pos+4]
        y = dst[pc-MOVE]
        need(x.mnemonic == y.mnemonic and "rip" in x.op_str and "rip" in y.op_str, "data operation")
        need(pc+y.size+int.from_bytes(y.bytes[-4:], "little", signed=True) == va, "RIP")
        print("data", hex(pos), symbol.name, hex(pc), hex(va), literal.hex())
    need(len(names) == 5, "high endpoint reused")
    for pos, pc, op, dest, native in BRANCHES:
        x, y = src[pos], dst[pc-MOVE]
        need(x.mnemonic == y.mnemonic == op and x.operands[0].imm == dest and
             MOVE+y.operands[0].imm == native, "branch target")
        need(x.bytes[-4:] != y.bytes[-4:], "different distances")
        print("edge", hex(pos), x.bytes.hex(), hex(dest), hex(pc), y.bytes.hex(), hex(native))
    # Register choices differ. Require the specific operation and spelling
    # on each side and one differing byte per instruction. No code rewriting.
    changes = {
        0xff: ("cvtsi2sd", "xmm1, r15", "xmm1, r14"),
        0x128: ("cvtsi2sd", "xmm0, r13", "xmm0, r12"),
        0x13a: ("movabs", "r14, 0x7fffffffffffffff", "r13, 0x7fffffffffffffff"),
        0x144: ("and", "rax, r14", "rax, r13"),
        0x225: ("cmova", "rax, r14", "rax, r13"),
    }
    for pos, (name, left, right) in changes.items():
        va = pos + (0x448bd29-0xff if pos < 0x187 else 0x448be50-0x208)
        x, y = src[pos], dst[va-MOVE]
        need(x.mnemonic == y.mnemonic == name and (x.op_str, y.op_str) == (left, right), "register role")
        need(sum(a != b for a, b in zip(x.bytes, y.bytes, strict=True)) == 1, "one register byte")
        print("register", hex(pos), hex(va), x.bytes.hex(), y.bytes.hex(), name, left, "/", right)
    for start, end, native in [(0xff, 0x187, 0x448bd29), (0x208, 0x233, 0x448be50)]:
        def check(part):
            for pc, ins in src.items():
                if not start <= pc < end:
                    continue
                at = pc-start
                other = part[at:at+ins.size]
                if pc in changes:
                    op, _, right = changes[pc]
                    try:
                        item = decode(bytes(other))
                    except ValueError:
                        return False
                    if len(item) != 1 or (item[0].mnemonic, item[0].op_str) != (op, right):
                        return False
                    if sum(a != b for a, b in zip(ins.bytes, other)) != 1:
                        return False
                    continue
                if any(pc == b[0] for b in BRANCHES):
                    target, = [b[4] for b in BRANCHES if pc == b[0]]
                    if (other[:-4] != ins.bytes[:-4] or
                            native+at+ins.size+int.from_bytes(other[-4:], "little", signed=True) != target):
                        return False
                    continue
                if "rip" in ins.op_str:
                    va, = [f[2] for f in FIELDS if f[0] == pc+ins.size-4]
                    expected = ins.bytes[:-4] + struct.pack("<i", va-native-at-ins.size)
                else:
                    expected = ins.bytes
                if expected != other:
                    return False
            return True
        part = raw[native-MOVE:native-MOVE+end-start]
        need(check(part), "block")
        for i in range(len(part)):
            changed = bytearray(part)
            changed[i] ^= 1
            need(not check(changed), "mutation")
        equal = sum(a == b for a, b in zip(part, code[start:end], strict=True))
        print("span", hex(start), hex(native), equal, "raw equal of", len(part), "mutations rejected")
    print("unmatched", hex(MOVE), len(code), len(raw), "fields", len(refs))
    print("object", code.hex())
    print("target", raw.hex())


def cases(root):
    # Force the conversion boundaries in isolation as well as valid part/whole ratios.
    amounts = [LO, LO+1, LO+513, -(1 << 53)-1, -3, -1, 0, 1, 3, (1 << 53)+1, HI-512, HI-1, HI]
    totals = sorted({(1 << k)+d for k in (0, 1, 2, 31, 32, 52, 53, 54, 62, 63)
                     for d in (-1, 0, 1) if 0 < (1 << k)+d <= -LO})
    inputs = [(a, p, n) for n in totals for p in sorted({1, n//2, n//2+1, n-1, n})
              if 0 < p <= min(n, HI) for a in amounts]
    legal = len(inputs)
    inputs += [(a, p, n) for a in (LO, 0, HI) for p, n in [(0, 0), (1, 0), (2, 1), (HI, 1)]]
    payload = "".join(f"{a} {p} {n}\n" for a, p, n in inputs)
    binary = root / "probe"
    cmd = ["rustc", "+1.95.0", "-O", "--edition=2021", "-Coverflow-checks=yes", "--cfg", "probe"]
    print(*cmd, "share.rs")
    subprocess.run(cmd + [HERE / "share.rs", "-o", binary], check=True)
    output = subprocess.check_output([binary], text=True, input=payload)
    def sat(x):
        return max(LO, min(HI, int(x)))
    mismatches = Counter()
    for index, ((a, p, n), got) in enumerate(zip(inputs, map(int, output.splitlines()), strict=True)):
        # Round integer inputs, division, then product separately to binary64.
        x, y, z = [Fraction(float(v)) for v in (a, p, n)]
        f = float(x * Fraction(float(y/z))) if n else 0.0
        need(got == sat(f), "binary64 conversion")
        if index >= legal:
            print("synthetic", a, p, n, got)
            continue
        for kind, wrong in [("exact rational", sat(Fraction(a*p, n))),
                            ("multiply first", sat(float(Fraction(float(x*y))/z))),
                            ("nearest", sat(round(f))), ("floor", sat(f//1))]:
            if got != wrong:
                if not mismatches[kind]:
                    print(kind, a, p, n, "got", got, "wrong", wrong)
                mismatches[kind] += 1
    need(len(mismatches) == 4, "rounding controls")
    print("bounded ratios", legal, "differences", dict(mismatches))
    print("input output SHA256", elf.sha(payload.encode()), elf.sha(output.encode()))


def main():
    t = elf.Target()
    raw = t.read(MOVE, t.fde_extent(MOVE))
    need(len(raw) == 3317, "transition FDE")
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    print(*RUST)
    deps = dependencies()
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        one = build(root/"one", deps)
        need(one[:4] == build(root/"two", deps)[:4], "repeat object")
        inspect(t, one, raw)
        cases(root)


if __name__ == "__main__":
    main()
