"""Static #115 restart subtraction vs independently compiled Rust. Run from root."""
import hashlib
import io
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

packet = Path(__file__).resolve().parent
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("wrong target")
print("RE-012 #115", digest)
elf = ELFFile(io.BytesIO(data))


def read(addr, size):
    off, = elf.address_offsets(addr, size)
    return data[off:off + size]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


extents = {f["start"]: f["end"] for f in eh_frame_records(data)[1]}
for start, end in [(0x162a290, 0x162a42b), (0x2aeaef0, 0x2af0654)]:
    require(extents[start] == end, "FDE")
    print("FDE", hex(start), hex(end))

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
for start, end, expected in [
    (0x162a290, 0x162a42b, "4e6a48de01cb915adb84718584904b4aa3546e1507b109ac85851f7e2247d0f5"),
    (0x2aeff29, 0x2aeffe8, "feaddd787ed51927b11c79f8335092f8879d67731eccc60c1d3d0961d4dc4cd1"),
]:
    raw = read(start, end - start)
    require(hashlib.sha256(raw).hexdigest() == expected, "instruction bytes")
    decoded = list(md.disasm(raw, start))
    require(sum(i.size for i in decoded) == len(raw), "decode")
    ins.update((i.address, i) for i in decoded)
    print(hex(start), len(raw), "bytes", len(decoded), "instructions")
    for i in decoded:
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def rip(addr):
    i = ins[addr]
    mem = i.operands[-1].mem
    require(mem.base == capstone.x86.X86_REG_RIP, "RIP operand")
    return addr + i.size + mem.disp


def check_branch(i, opcode, target):
    require(i.mnemonic == opcode and i.operands[0].imm == target and target in ins,
            f"branch {i.address:x}")


for addr in (0x162a2f2, 0x162a345):
    check_branch(ins[addr], "je", 0x162a41e)
check_branch(ins[0x2aeffb2], "je", 0x2aeffb8)
check_branch(ins[0x2aeffca], "ja", 0x2aeffe1)
require(ins[0x162a41d].mnemonic == "ret", "return")
slot = rip(0x2aeff63)
rel, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
        if r["r_offset"] == slot]
require(slot == 0x64e0fc0 and rel["r_info_type"] == 8 and
        rel["r_addend"] == 0x162a290, "relative call")
print("2aeff63 ->", hex(slot), "->", hex(rel["r_addend"]))
table = read(rip(0x162a2e0), 400)
require(all(v == sum(k % 4 == 0 and (k % 100 != 0 or k == 0) for k in range(y))
            for y, v in enumerate(table)), "leap table")
scale, sentinel, limit = (struct.unpack("<d", read(rip(a), 8))[0]
                          for a in (0x2aeff96, 0x2aeffaa, 0x2aeffc2))
require((scale, sentinel, limit) == (1e9, float("inf"), 600.), "constants")
print("table", hex(rip(0x162a2e0)), len(table), "constants", scale, sentinel, limit)
bad = bytearray(ins[0x2aeffca].bytes)
bad[0] = 0x73  # JAE keeps the same destination but changes equality
try:
    check_branch(next(md.disasm(bytes(bad), 0x2aeffca)), "ja", 0x2aeffe1)
except ValueError as error:
    print("rejected JA -> JAE:", error)
else:
    raise ValueError("missed corrupt comparison")


def day(packed):
    year = packed >> 13
    q = ((year * 0x51eb851f) >> 39) + int(year < 0)
    rem = year - 400 * q
    index = rem + (400 if rem < 0 else 0)
    local = 365 * index + table[index] + ((packed >> 4) & 511)
    return (q - int(rem < 0)) * 0x23ab1 + local if local else None


def reference(a, b):
    # Register arithmetic on normal paths, including signed high-product shifts.
    d, e = day(a[0]), day(b[0])
    if d is None or e is None:
        return "exception"
    _, s, n = a
    _, t, m = b
    adj = -int(n >= 10**9 and s < t)
    if m >= 10**9 and s > t:
        adj = 1
    diff = n - m
    high = (diff * 0x112e0be826d694b3) >> 64
    q = (high >> 26) + int(high < 0)
    rem = diff - q * 10**9
    rax = (d - e) * 0x15180 + s - t + q + adj + (rem >> 63)
    edx = rem + ((rem >> 63) & 10**9)
    carry = int(rax < 0 and edx > 0)
    value = float(edx - carry * 10**9) / scale + float(rax + carry)
    return struct.pack(">d", value if value > 0 and value != sentinel else 0.).hex()


rng = random.Random(3927)
cases = []
for year in range(-800, 801):
    for n in [0, 1, 2, 999999999, 1000000000, 1999999999, 2**32 - 1]:
        date = (year << 13) | 16 | (year & 15)
        cases.append(((date, 601, n), (date, 1, 1)))
        cases.append(((date, 1, n), (date - 8192, 86399, 1000000000)))
for _ in range(4096):
    cases.append(tuple((rng.randrange(-2**31, 2**31), rng.getrandbits(32),
                        rng.getrandbits(32)) for _ in range(2)))
cases += [((0, 0, 0), (16, 0, 0)), ((16, 0, 0), (-400 << 13, 0, 0)),
          ((2**31-1, 2**32-1, 0), (-2**31, 0, 2**32-1))]
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "librestart.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_restart_threshold",
                           "src/node115-restart-threshold/src/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [packet / "probe.rs", "--extern", f"node115_restart_threshold={lib}",
                           "-o", exe], check=True)
    lines = "".join(" ".join(map(str, a + b)) + "\n" for a, b in cases)
    actual = subprocess.check_output([exe], text=True, input=lines).splitlines()
for (a, b), got in zip(cases, actual, strict=True):
    want = reference(a, b)
    require(got == want, (a, b, got, want))
print(len(cases), "Rust comparisons, exceptions", actual.count("exception"), "mismatches 0")
