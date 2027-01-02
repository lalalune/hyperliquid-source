"""Run from repository root. Only locally compiled Rust is executed."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-daycount-date/src")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
if not (sha((src/"lib.rs").read_bytes()) == "1c886a59338eba55c204105527505e47f8e6247b7bc86e9e67b77be069567087"):
    raise AssertionError()
if not (sha((src/"millis.rs").read_bytes()) == "b2efa67080a34d5af67ed0146013e7a8301fe14b5d9c752e1272dd1615ae0dc5"):
    raise AssertionError()
f = open("artifacts/node/115/hl-node", "rb")
if not (sha(f.read()) == digest):
    raise AssertionError()
print("RE-001 #3906 node115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)
elf = ELFFile(f)
dw = elf.get_dwarf_info()
s = dw.eh_frame_sec
frames = CallFrameInfo(s.stream, s.size, s.address, dw.structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, n):
    off, = elf.address_offsets(va, n)
    f.seek(off)
    return f.read(n)


def body(fde, start, size, expected):
    h = frames._parse_entry_at(fde - s.address).header
    if not ((h.initial_location, h.address_range) == (start, size)):
        raise AssertionError()
    data = read(start, size)
    if not (sha(data) == expected):
        raise AssertionError()
    ins = {i.address: i for i in md.disasm(data, start)}
    if not (sum(i.size for i in ins.values()) == size):
        raise AssertionError()
    print(f"FDE {fde:x} [{start:x},{start+size:x}) {size}B {len(ins)}ins", expected)
    return ins


a = body(0xe5e270, 0x3d4f490, 239, "19e6bf4e9f99c14e27251c6f84d6f901558a8a8a35fcb5f3d4e00bd35d36c2ca")
d = body(0xcbee04, 0x1628f50, 378, "3e1c87803439d929d85b9ff77ea4ba6fca238fe6584dfdcea4ea56e4a353581d")
h = body(0xcb7c70, 0x1567a50, 120, "4b8199160c11414316fe829c5e1512b384feb3c4b73b87b0abac132c92e30d99")


def rip(i):
    mem = i.operands[-1].mem
    if not (mem.base == cs.x86.X86_REG_RIP):
        raise AssertionError()
    return i.address + i.size + mem.disp


slot = rip(a[0x3d4f505])
if not (slot == 0x64dfff0):
    raise AssertionError()


def check_slot(data):
    records = struct.iter_unpack("<QQq", data)
    if [(ty, x) for off, ty, x in records if off == slot] != [(8, 0x1628f50)]:
        raise ValueError("date relocation mismatch")


rela = elf.get_section_by_name(".rela.dyn").data()
check_slot(rela)
entry = bytearray(struct.pack("<QQq", slot, 8, min(d)))
pos = rela.index(entry)
if not (pos % 24 == 0):
    raise AssertionError()
entry[16] ^= 1
try:
    check_slot(entry)
except ValueError as exc:
    print("corrupt RELA addend 1628f51 rejected:", exc)
else:
    raise AssertionError("corrupt relocation accepted")
print(f"slot {slot:x} R_X86_64_RELATIVE -> 1628f50")
if not (a[0x3d4f569].operands[0].imm == min(h)):
    raise AssertionError()
if not (rip(d[0x1628fb5]) == 0x46bcaa and rip(d[0x162905b]) == 0x46be3b):
    raise AssertionError()
starts = read(0x46bcaa, 401)
flags = read(0x46be3b, 400)
for ins in (a, h):
    todo, seen = [min(ins)], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp"):
            todo.append(pc + i.size)
    if not (seen == set(ins)):
        raise AssertionError()
for i in [*a.values(), h[0x1567ab6], h[0x1567aba], h[0x1567ac7]]:
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def imm(pc):
    return a[pc].operands[-1].imm


limit = imm(0x3d4f4ce)
epoch = a[0x3d4f4ff].operands[1].mem.disp
if not (limit == (2**31 - epoch) * 86400000 - 1):
    raise AssertionError()
m1, m2, m3 = map(imm, (0x3d4f4a5, 0x3d4f4b9, 0x3d4f4ee))
for m, div, shift, bound in [(m1, 125, 68, 2**61-1),
                             (m2, 86400, 70, limit//1000),
                             (m3, 84375, 70, limit >> 10)]:
    delta = m * div - (1 << shift)
    if not (delta >= 0 and delta * bound < 1 << shift):
        raise AssertionError()
    print("divisor", div, "excess", delta, "max numerator", bound)


def expected(ms, fill):
    out = bytearray([fill]*16)
    sec = ((ms >> 3) * m1) >> 68
    if ms <= limit:
        raw = (((ms >> 10) * m3) >> 70) + epoch
        if raw + 365 < 2**31:
            cycle, rem = divmod(raw + 365, 146097)
            y, r = divmod(rem, 365)
            if r < starts[y]:
                y -= 1
                r += 365
            year = cycle*400 + y
            ordinal = r - starts[y] + 1
            if year <= 262142:
                packed = (year << 13) | (ordinal << 4) | flags[y]
                if not (packed & 0x1ff8 < 0x16e1):
                    raise AssertionError()
                sub = ((ms - sec*imm(0x3d4f50f)) & 0xffffffff)*imm(0x3d4f519)
                sod = sec - ((sec*m2) >> 70)*imm(0x3d4f524)
                struct.pack_into("<H", out, 0, imm(0x3d4f547))
                struct.pack_into("<III", out, 4, packed, sod, sub)
                return bytes(out)+b"\0", "date"
        path = "zero"
    else:
        path = "guard"
    struct.pack_into("<H", out, 0, imm(0x3d4f579))
    struct.pack_into("<Q", out, 8, ms ^ 0xabc0123456789def)
    return bytes(out)+b"\1", path


cut = 8210266876800000
edges = [0, 999, 1000, 86399999, 86400000, cut-1, cut, limit, limit+1, 2**64-1]
cases = set(edges)
for i in range(146097):
    cases.add(i*86400000 + (i*7919 % 86400000))
for i in range(1000):
    cases.add(cut-1000+i)
for i in range(4096):
    cases.add(i*cut//4096)
    cases.add(i*limit//4096)
inputs, outputs = bytearray(), bytearray()
counts = dict(date=0, zero=0, guard=0)
for ms in sorted(cases):
    for fill in (0xa5, 0x5a):
        inputs.extend(struct.pack("<QB", ms, fill))
        result, branch = expected(ms, fill)
        outputs.extend(result)
        counts[branch] += 1
        if ms in edges and fill == 0xa5:
            print(ms, branch, result.hex())
if not (expected(cut-1, 0)[1] == "date" and expected(cut, 0)[1] == "zero"):
    raise AssertionError()
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust+["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as td:
    tmp = Path(td)
    core = tmp/"libnode115_daycount_date.rlib"
    unit = tmp/"libmillis.rlib"
    exe = tmp/"probe"
    build = rust + ["--edition=2024", "-O", "-Cpanic=abort"]
    subprocess.run(build + ["--crate-name=node115_daycount_date", "--crate-type=rlib",
                            src/"lib.rs", "-o", core], check=True)

    def run(path):
        subprocess.run(build + ["--crate-name=millis", "--crate-type=rlib", path,
                                "--extern", f"node115_daycount_date={core}", "-o", unit], check=True)
        subprocess.run(build + [packet/"probe.rs", "-L", tmp, "--extern",
                                f"millis={unit}", "-o", exe], check=True)
        data = subprocess.check_output([exe], input=inputs)
        if not (len(data) == len(outputs)):
            raise AssertionError()
        return [i//17 for i in range(0, len(data), 17) if data[i:i+17] != outputs[i:i+17]]

    source = src/"millis.rs"
    bad = run(source)
    print(len(cases), "inputs x2", counts, "mismatches", len(bad), "output sha256", sha(outputs))
    if not (not bad):
        raise AssertionError()
    mutant = tmp/"bad.rs"
    mutant.write_text(source.read_text().replace("1_000_000", "1_000_001"))
    bad = run(mutant)
    if not (bad and struct.unpack_from("<Q", inputs, 9*bad[0])[0] == 999):
        raise AssertionError()
    print("corrupt nanos multiplier rejected", len(bad), "mismatches first ms=999")
