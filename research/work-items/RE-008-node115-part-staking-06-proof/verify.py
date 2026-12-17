"""Static #115 operand checks and offline comparison with independent Rust."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sections

PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = (ROOT / "artifacts/node/115/hl-node").read_bytes()
if hashlib.sha256(elf).hexdigest() != PIN:
    raise ValueError("wrong target")
print("RE-008 #3928 node #115", PIN, "capstone", cs.__version__)
secs = sections(elf)
text, = (s for s in secs if s["name"] == ".text" and s["flags"] & 4)
_, fdes = eh_frame_records(elf, secs)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for start, end in [(0x3c3d480, 0x3c3f412), (0x3c36ba0, 0x3c374dd)]:
    fde, = (f for f in fdes if f["start"] == start)
    offset = start - text["address"]
    if fde["end"] != end or not 0 <= offset <= text["size"] - (end - start):
        raise ValueError("extent")
    pos = text["offset"] + offset
    body = elf[pos:pos + end - start]
    ins = list(md.disasm(body, start))
    if sum(i.size for i in ins) != len(body):
        raise ValueError("incomplete disassembly")
    print("FDE", hex(start), hex(end), len(ins), hashlib.sha256(body).hexdigest())
    code.update((i.address, i) for i in ins)

calls = [a for a, i in code.items() if i.mnemonic == "call" and i.op_str == "0x3c36ba0"]
if calls != [0x3c3e77b, 0x3c3ea49]:
    raise ValueError("xrefs")


def block(addr, expected):
    for line in expected.splitlines():
        i = code[addr]
        print(hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)
        if i.mnemonic + " " + i.op_str != line:
            raise ValueError(line)
        addr += i.size
    return addr


block(calls[1], "call 0x3c36ba0")
block(calls[0], """call 0x3c36ba0
mov r12, qword ptr [rsp + 0xd0]
mov word ptr [r12], 0x1a2""")
block(0x3c36bbb, """mov r14, rdi
mov rax, qword ptr [rdi + 0x48]
mov rcx, rax
neg rcx
jno 0x3c36ccb""")
block(0x3c36e72, "mov qword ptr [rsp], 0")
block(0x3c36ccb, """mov rcx, qword ptr [r14 + 0x60]
test rcx, rcx
je 0x3c36e72
mov rdx, qword ptr [r14 + 0x58]
add rcx, rdx
dec rcx
xor edx, edx
cmp rcx, rax
cmovae rdx, rax
sub rcx, rdx
lea rax, [rcx + rcx*4]
shl rax, 4
add rax, qword ptr [r14 + 0x50]
mov rax, qword ptr [rax]
mov qword ptr [rsp], rax""")

rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
    lib = "node115_validator_unregister"
    path = str(Path(d) / ("lib" + lib + ".rlib"))
    exe = str(Path(d) / "probe")
    subprocess.run(rust + ["--crate-type=lib", "--crate-name", lib,
                   ROOT / "src/node115-validator-unregister/lib.rs", "-o", path], check=True)
    subprocess.run(rust + [HERE / "probe.rs", "--extern", lib + "=" + path, "-o", exe], check=True)
    output = subprocess.check_output([exe])

stride = (1 + code[0x3c36cee].operands[1].mem.scale) << code[0x3c36cf2].operands[1].imm
width = code[0x3c36cfa].operands[1].size
accepted = code[0x3c3e788].operands[1].imm
empty = code[0x3c36e72].operands[1].imm
rows = [tuple(map(int, line.split())) for line in output.splitlines()]
cases = [(c, h, n) for c in range(18) for h in range(max(c, 1)) for n in range(c + 1)]
if [row[:3] for row in rows] != cases:
    raise ValueError("missing Rust cases")


def differences(condition):
    if condition not in ("cmovae", "cmova"):
        raise ValueError(condition)
    for cap, head, length, status, actual in rows:
        key = empty
        if length:
            tail = head + length - 1
            if tail > cap or (tail == cap and condition == "cmovae"):
                tail -= cap
            buf = bytes((31 * i + 7) % 256 for i in range(stride * cap))
            off = stride * tail
            key = int.from_bytes(buf[off:off + width], "little") if off + width <= len(buf) else None
        if (status, actual) != (accepted, key):
            yield cap, head, length, actual, key


wrap = code[0x3c36ce7]
bad = list(differences(wrap.mnemonic))
print("stride", stride, "width", width, "cases", len(rows), "mismatches", len(bad),
      "Rust output SHA256", hashlib.sha256(output).hexdigest())
if bad:
    raise ValueError(bad[:3])
changed = bytearray(wrap.bytes)
changed[2] ^= 4
mutant, = md.disasm(bytes(changed), wrap.address)
errors = list(differences(mutant.mnemonic))
print("corruption", changed.hex(), mutant.mnemonic, mutant.op_str,
      "mismatches", len(errors), "first", errors[:1])
if [(c, h, n) for c, h, n, *_ in errors] != [(c, h, n) for c, h, n in cases if n and h+n-1 == c] or not errors:
    raise ValueError("wrap control failed")
