"""Static #115 sweep decision and comparison with the real tracker crate."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("assertions required")
data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("target", sha, "capstone", cs.__version__)
secs = sections(data)
extents = {r["start"]: r["end"] for r in eh_frame_records(data, secs)[1]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    s, = [s for s in secs if s["address"] and s["type"] != 8
          and s["address"] <= va and va + size <= s["address"] + s["size"]]
    off = va - s["address"] + s["offset"]
    return data[off:off + size]


slots = {0x64e7900, 0x64e7908, 0x64e1270, 0x64e0f58, 0x64e0f78}
rela, = [s for s in secs if s["name"] == ".rela.dyn"]
rel = {va: dst for va, info, dst in struct.iter_unpack("<QQq", read(rela["address"], rela["size"]))
       if va in slots and info == 8}
ins = {}
for start, end in [(0x2bdf8f0, 0x2beafa1), (0x162a160, 0x162a284),
                   (0x1567ad0, 0x1567b94), (0x162a9a0, 0x162ab02),
                   (0x2a8ccc0, 0x2a8d335), (0x3be8660, 0x3be8984),
                   (0x3be7fc0, 0x3be8654)]:
    assert extents[start] == end
    print("FDE", hex(start), hex(end))
    if start in (0x2a8ccc0, 0x3be8660, 0x3be7fc0):
        continue
    rows = list(md.disasm(read(start, end-start), start))
    assert rows[-1].address + rows[-1].size == end
    ins.update((i.address, i) for i in rows)


def rip(i):
    return i.address + i.size + i.disp


for va, i in ins.items():
    if 0x2be3ecd <= va < 0x2be414f or va in (
        0x162a171, 0x162a24d, 0x162a254, 0x162a257, 0x162a1a7, 0x162a1b0,
        0x162a9c9, 0x162a9f7, 0x162aaa8, 0x162aaab, 0x162aa12, 0x162aa6b,
        0x1567ad5, 0x1567ae2, 0x1567ae7, 0x1567aeb, 0x1567b00):
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
        dst = rel.get(rip(i)) if i.mnemonic == "call" else None
        print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str} {hex(dst) if dst else ''}".rstrip())

for va, dst in [(0x2be3ecd, 0x3be8660), (0x2be4149, 0x3be7fc0),
                (0x2be3f02, 0x162a160), (0x2be3f8f, 0x162a160),
                (0x162a1b0, 0x162a9a0), (0x2be3f59, 0x1567ad0),
                (0x2be3fe9, 0x1567ad0)]:
    i = ins[va]
    assert i.mnemonic == "call" and i.reg_name(i.operands[0].mem.base) == "rip"
    assert rel[rip(i)] == dst


def imm(va):
    op = ins[va].operands[-1]
    assert op.type == cs.CS_OP_IMM
    return op.imm


assert imm(0x2be4066) == 0x2a8ccc0 and ins[0x2be4066].mnemonic == "call"
assert ins[0x2be3fef].op_str == "bl, al"
assert ins[0x2be3ff1].mnemonic == "je" and imm(0x2be3ff1) == 0x2be4243
assert ins[0x2be4029].mnemonic == "cmovne"
assert ins[0x2be4010].disp == ins[0x2be404c].disp == 0x4230
assert ins[0x2be4017].disp == ins[0x2be4058].disp == 0x300
assert rip(ins[0x2be3f35]) == rip(ins[0x2be3fc2]) == 0x7bd538
epoch = struct.unpack("<iII", read(0x7bd538, 12))
assert epoch == (imm(0x2be3f13)+1, 0, 0) == (imm(0x2be3fa0)+1, 0, 0)
assert epoch[0] >> 13 == 1970 and epoch[0] >> 4 & 511 == 1
print("fallback", epoch)
delay = imm(0x2be3f85)
assert delay == imm(0x2be3ef8) == 10
mask = (1 << 64) - 1
magic = imm(0x2be402d) & mask
shift = 64 + imm(0x2be403d)
align = imm(0x2be4041)
factor = 1 + ins[0x2be4045].operands[1].mem.scale
mul, bits = imm(0x1567ae2), imm(0x1567aeb)
day = imm(0x162aa6b)
assert day == 86400 and all((s * mul >> bits) == s // 3600 for s in range(day))


def hour(t, lag):
    d, s, ns = t
    shifted = (d - 719163)*day + s + (ns >= 10**9) - lag
    return (max(0, shifted) % day) * mul >> bits


def expected(a, b, old, lag):
    if hour(a, delay) == hour(b, lag):
        return f"- {old}"
    n = old + 1 if old != mask else mask
    return f"{old} {n - ((n * magic >> shift) & align) * factor}"


cases = []
for d in (719162, 719163, 719164):
    for s in range(day):
        prev = (d - (s == 0), (s-1) % day, 999999999)
        cases.append((prev, (d, s, 0), s % 40))
        if s % 60 == 59:
            cases.append(((d, s, 1999999999), (d + (s == day-1), (s+1) % day, 0), 39))
for n in [*range(81), 1 << 63, mask-1, mask]:
    for d, s in [(719165, 10), (719167, 3610), (719164, 9)]:
        cases.append(((719164, 10, 0), (d, s, 0), n))

with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
    cargo = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j2",
             "--features", "tracker", "--manifest-path", "src/node115-agent-erase-state/Cargo.toml",
             "--target-dir", tmp]
    subprocess.run(cargo, check=True, cwd=ROOT)
    lib = Path(tmp) / "release"
    probe = Path(tmp) / "probe"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", str(HERE/"probe.rs"),
                    "--extern", f"node115_agent_erase_state={lib}/libnode115_agent_erase_state.rlib",
                    "-L", f"dependency={lib}/deps", "-o", probe], check=True)
    inputs = "".join(" ".join(map(str, (*a, *b, n))) + "\n" for a, b, n in cases)
    got = subprocess.check_output([probe], input=inputs, text=True).splitlines()
assert len(got) == len(cases)
for case, result in zip(cases, got):
    assert expected(*case, delay) == result, (case, result)
print("Rust comparisons", len(got), "mismatches 0")
# Change just the second delay immediate in an in-memory instruction copy.
i = ins[0x2be3f85]
bad = bytearray(i.bytes)
bad[i.imm_offset] ^= 1
mutant, = md.disasm(bytes(bad), i.address)
lag = mutant.operands[-1].imm
errors = sum(expected(*case, lag) != result for case, result in zip(cases, got))
assert lag == 11 and errors > 0
print("corrupt delay", bad.hex(), lag, "mismatches", errors)
