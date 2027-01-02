"""Static comparison of the expanded begin prefix with the offline Rust adapter."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys

import capstone

sys.path.insert(0, "tools")
from foundation_lsda_call_site import TARGET, parse_sections, walk_eh_frame

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = Path(TARGET).read_bytes()
if not (hashlib.sha256(image).hexdigest() == digest):
    raise AssertionError()
print("RE-001 #3906 #115", digest, "Python", sys.version.split()[0], "capstone", capstone.__version__)
sections = {s["name"]: s for s in parse_sections(image)}
frame = sections[".eh_frame"]
off = frame["offset"]
_, fdes = walk_eh_frame(image[off:off + frame["size"]], frame["va"])
text = sections[".text"]
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
ins = {}
for start, end in [(0x5a06600, 0x5a07eb6), (0x5483f50, 0x5484663)]:
    if not ([f["end"] for f in fdes if f["entry"] == start] == [end]):
        raise AssertionError()
    if not (text["va"] <= start < end <= text["va"] + text["size"]):
        raise AssertionError()
    offset = text["offset"] + start - text["va"]
    body = image[offset:offset + end - start]
    print("FDE", hex(start), hex(end), hashlib.sha256(body).hexdigest())
    stop = 0x5a067b2 if start == 0x5a06600 else 0x548424a
    for i in decoder.disasm(body[:stop-start], start):
        ins[i.address] = i
    if not (i.address + i.size == stop):
        raise AssertionError()

ranges = [(0x5a06788, 0x5a067b2), (0x5483f50, 0x548417d), (0x5484231, 0x548424a)]
rows = []
for lo, hi in ranges:
    while lo < hi:
        i = ins[lo]
        rows.append(f"{lo:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        lo += i.size
    if not (lo == hi):
        raise AssertionError()
listing = "\n".join(rows) + "\n"
if not (listing == (packet / "disassembly.txt").read_text()):
    raise AssertionError()
for site, mnemonic, target in [
    (0x5a067ad, "call", 0x5483f50), (0x5483fac, "jmp", 0x5483fd3),
    (0x548400b, "je", 0x5484024), (0x5484014, "jne", 0x5484024),
    (0x548401e, "jne", 0x54845ff), (0x5484058, "jg", 0x548407f),
    (0x54840f5, "je", 0x5484231), (0x548410a, "jbe", 0x5484113),
    (0x548423f, "ja", 0x548410c), (0x5484245, "jmp", 0x5484113),
    (0x5484177, "jbe", 0x548452e),
]:
    if not (ins[site].mnemonic == mnemonic and ins[site].operands[0].imm == target):
        raise AssertionError()
print(len(rows), "instructions checked including wrapper call and both division arms")


def check_source(i):
    if (i.mnemonic, i.op_str) != ("mov", "rcx, qword ptr [r9]"):
        raise ValueError("mirror source changed")


mirror = ins[0x5484036]
check_source(mirror)
bad = bytearray(mirror.bytes)
bad[-1] ^= 1  # change the base from r9 to r8
try:
    check_source(next(decoder.disasm(bytes(bad), mirror.address)))
except ValueError as e:
    print("rejected", bad.hex(), e)
else:
    raise AssertionError("corrupt source accepted")


def imm(at):
    return ins[at].operands[-1].imm


def native_ms(date, sec, nano):
    # Translate the reciprocal products and shifts in the selected static slice.
    year = (date if date < 2**31 else date - 2**32) >> imm(0x548404b)
    prior = year - 1
    cycles = 0
    if year <= 0:
        cycles = 1 + ((1-year) * imm(0x5484062) >> imm(0x5484069))
        prior += cycles * imm(0x548406f)
    century = prior * imm(0x5484095) >> imm(0x54840a3)
    days = (date >> imm(0x548407f)) & imm(0x5484082)
    days += cycles * (imm(0x5484079) - 2**32)
    days += (prior * imm(0x5484089) >> imm(0x548408f)) - century + (century >> imm(0x54840ac))
    days += imm(0x54840b3) - 2**32
    ms = (days * imm(0x54840ba) + sec) * imm(0x54840d1)
    return max(0, ms + (nano * imm(0x54840c6) >> imm(0x54840cd)))


work = Path("work/f15-build")
crate = "src/node115-checkpoint-clock-text/Cargo.toml"
subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--locked", "--offline",
                "--manifest-path", crate, "--target-dir", work], check=True)
subprocess.run(["rustc", "+1.95.0", "--edition=2024", packet / "probe.rs",
                "-L", f"dependency={work}/debug/deps", "--extern",
                f"node115_checkpoint_clock_text={work}/debug/libnode115_checkpoint_clock_text.rlib",
                "-o", work / "probe"], check=True)
inputs, expected = [], []
for year, ordinal, sec, nano, divisor in itertools.product(
    [-262143, -400, 0, 1, 1969, 1970, 2000, 2100, 2400, 262142],
    [1, 60, 365], [0, 86399], [0, 999999, 1000000, 1001000000, 1999999999],
    [1, 1000, 2**32, 2**64-1],
):
    date = ((year << 13) | (ordinal << 4) | 7) & 0xffffffff
    q = native_ms(date, sec, nano) // divisor
    for old in [0, q, q+1]:
        inputs.append(f"{date} {sec} {nano} {divisor} {old}\n")
        expected.append(f"{max(old,q)} {int(q > old)}")
out = subprocess.run([work / "probe"], input="".join(inputs), text=True, capture_output=True, check=True)
for case, result, want in zip(inputs, out.stdout.splitlines(), expected, strict=True):
    if not (result == want):
        raise AssertionError((case, result, want))
print(len(inputs), "static arithmetic vs Rust bucket and flag comparisons passed")
