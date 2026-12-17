"""Run from checkout root. Static target reads and independent Rust only."""
import hashlib
import struct
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
src = Path("src/node115-order-group-admission/src")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("assertions required")
with target.open("rb") as stream:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
print("RE-006 #3915 node115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)
elf = ELFFile(target.open("rb"))


def read(va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    assert len(data) == size
    return data


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for fde, start, end in [
    (0x138b16c, 0x5932490, 0x5933007),
    (0xf58b54, 0x517c040, 0x517c84d),
    (0xfcc434, 0x5af1ba0, 0x5af1dd6),
    (0x1243258, 0x3c11570, 0x3c118d7),
]:
    length, back, delta, size = struct.unpack("<IIiI", read(fde, 16))
    cie = fde + 4 - back
    assert cie in (0xca6ed8, 0x103d604)
    assert read(cie + (16 if cie == 0xca6ed8 else 24), 1) == b"\x1b"
    assert length >= 12 and fde + 8 + delta == start and start + size == end
    body = list(md.disasm(read(start, size), start))
    assert sum(i.size for i in body) == size
    ins.update((i.address, i) for i in body)
    print(f"FDE {fde:x} {start:x}..{end:x} {size} bytes {len(body)} instructions")


def rip(pc):
    i = ins[pc]
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return pc + i.size + i.disp


def imm(pc):
    op = ins[pc].operands[-1]
    assert op.type == cs.x86.X86_OP_IMM
    return op.imm


assert imm(0x593269f) == 0x517c040 and imm(0x517c21a) == 0x5af1ba0
got = rip(0x517c278)
assert got == 0x64e4e90
rels = struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
assert [(kind, dest) for off, kind, dest in rels if off == got] == [(8, 0x3c11570)]
print(f"RELATIVE {got:x} -> 3c11570")
for lo, hi in [
    (0x5932688, 0x59326a4), (0x5af1bb1, 0x5af1bb6), (0x5af1be1, 0x5af1beb),
    (0x517c05d, 0x517c069), (0x517c0c7, 0x517c0e1), (0x517c127, 0x517c131),
    (0x517c154, 0x517c184), (0x517c1d5, 0x517c23c), (0x517c253, 0x517c2b4),
    (0x517c409, 0x517c413), (0x517c45d, 0x517c506), (0x517c5a7, 0x517c5bc),
]:
    while lo < hi:
        i = ins[lo]
        print(f"{lo:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.x86.X86_OP_IMM:
            assert imm(lo) in ins
        lo += i.size
    assert lo == hi

base = rip(0x517c290)
table = read(base, 20)


def dispatch(data):
    edges = [base + d for d in struct.unpack("<5i", data)]
    if edges != [0x517c2aa, 0x517c45d, 0x517c2aa, 0x517c45d, 0x517c4fc]:
        raise ValueError("bad selector edges")
    return edges


edges = dispatch(table)
print(f"table {base:x} {table.hex()}", *(hex(x) for x in edges))
try:
    dispatch(table[4:8] + table[4:])
except ValueError as exc:
    print("mutated selector 0 to valid selector 1 target rejected:", exc)
else:
    raise AssertionError("corrupt table accepted")

broad = imm(0x517c488)
unit = imm(0x517c4a2)
signed = imm(0x517c4b6)
divisor, = struct.unpack("<d", read(rip(0x517c4e3), 8))
print("caps", broad, unit, signed, "divisor", divisor)
assert ins[0x517c495].mnemonic == "seta" and ins[0x517c4d0].mnemonic == "setbe"
assert imm(0x517c4d5) == 0x517c5a7 and imm(0x517c286) == 0x517c409


def oracle(tag, selector, side, price, lots, reference):
    # Mathematical products retain high bits, including MUL overflow.
    if tag != imm(0x517c281):
        return f"trigger {reference} {side ^ imm(0x517c25e)}"
    image = bytearray([0xa5] * 112)
    edge = edges[selector]
    if edge == 0x517c4fc:
        code = imm(edge)
    elif price * lots > broad or reference * lots > broad:
        code = imm(0x517c49c)
        image[8:16] = bytes(range(1, 9))
    else:
        limit = unit * imm(edge)
        if price * lots <= min(signed, limit):
            return f"classify {reference} {side ^ imm(0x517c25e)}"
        code = imm(0x517c4eb)
        struct.pack_into("<d", image, 8, limit / divisor)
    struct.pack_into("<H", image, 0, code)
    return image.hex()


cases = [(2, s, s % 2, unit * imm(edges[s]) // 2 + d, 2, 1)
         for s in range(4) for d in (-1, 0, 1)]
cases += [(2, 1, 0, 1, 1, broad + d) for d in (-1, 0, 1)]
cases += [(2, 0, 1, broad, 1, 1), (2, 0, 1, broad + 1, 1, 1),
          (2, 3, 0, 1, 2, 1 << 63), (2, 3, 0, 1 << 63, 2, 1),
          (2, 4, 1, 1 << 63, 2, 1), (0, 4, 1, 10, 2, 9)]
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
Path("work").mkdir(exist_ok=True)
with TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libnode115_order_group_admission.rlib"
    exe = Path(tmp) / "probe"
    flags = ["--edition=2021", "-O"]
    subprocess.run(rust + flags + ["--crate-name=node115_order_group_admission",
                   "--crate-type=rlib", src / "lib.rs", "-o", lib], check=True)
    subprocess.run(rust + flags + [packet / "probe.rs", "--extern",
                   f"node115_order_group_admission={lib}", "-o", exe], check=True)
    inputs = "".join(" ".join(map(str, c)) + "\n" for c in cases)
    rows = subprocess.check_output([exe], input=inputs, text=True).splitlines()
for case, actual in zip(cases, rows, strict=True):
    expected = oracle(*case)
    assert expected == actual, (case, expected, actual)
    print(*case, "->", actual[:32])
print(len(cases), "Rust cases match, complete rejection images checked")
