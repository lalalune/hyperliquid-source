"""Static #115 envelope CFG and independent Rust comparison. Run from repo root."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import subprocess as sp
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__)
print(sp.check_output(["readelf", "--version"], text=True).splitlines()[0])
print(sp.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
elf = ELFFile(target.open("rb"))


def read(va, size):
    offset, = elf.address_offsets(va, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    assert len(data) == size
    return data


def lines(*args):
    with sp.Popen(["readelf", *args, target], stdout=sp.PIPE, text=True) as proc:
        yield from proc.stdout
        assert proc.wait() == 0


bounds = {0x2d3cc30: 0x2d3dd46, 0x36c2030: 0x36c204e}
found = {}
for line in lines("--debug-dump=frames"):
    match = re.search(r" FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)", line)
    if match and int(match[1], 16) in bounds:
        found[int(match[1], 16)] = int(match[2], 16)
        print(line.strip())
assert found == bounds
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
for start, end in bounds.items():
    body = list(md.disasm(read(start, end-start), start))
    assert body[-1].address + body[-1].size == end
    ins.update((i.address, i) for i in body)


def block(start, end, branches):
    if end <= start:
        raise ValueError("block range must be non-empty")
    seen = []
    while start < end:
        i = ins[start]
        print(f"{start:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}".rstrip())
        if i.group(cs.CS_GRP_JUMP):
            dest = i.operands[0].imm
            assert dest in ins
            seen.append((i.mnemonic, dest))
        start += i.size
    assert start == end and seen == branches


reject = 0x2d3cce9
block(0x2d3cc30, reject, [("jne", 0x2d3cd94), ("je", reject), ("je", 0x2d3d0c8)])
block(reject, 0x2d3cd94, [("jmp", 0x2d3d2a7)])
block(0x2d3d0c8, 0x2d3d12b, [("jne", reject)])
block(0x36c2030, 0x36c204e, [])
assert ins[0x2d3cd87].op_str == "word ptr [r14], bp"
assert ins[0x2d3cca7].op_str == "bp, 0x121"
assert ins[0x2d3cce5].op_str == "bp, 0x12b"


def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


call = ins[0x2d3d0ec]
assert call.mnemonic == "call" and rip(call) == 0x64e7860
slots = [line.strip() for line in lines("-rW") if line.startswith(f"{rip(call):016x} ")]
assert len(slots) == 1 and slots[0].split()[-2:] == ["R_X86_64_RELATIVE", "36c2030"]
print(slots[0])
table = rip(ins[0x36c2042])
assert table == 0x79dd60
classes = read(table, 92)
print(hex(table), classes.hex())
outer_tag, inner_tag, lanes, mask, wanted, bias, alias = (
    ins[a].operands[1].imm for a in
    (0x2d3cc51, 0x2d3ccab, 0x2d3ccda, 0x2d3d0f2, 0x2d3d0f4, 0x36c2033, 0x36c2039)
)
assert (outer_tag, inner_tag, lanes, mask, wanted, bias, alias) == (186, 186, 65535, 6, 2, 134, 20)
assert all(ins[a].operands[0].size == 4 for a in (0x2d3cc51, 0x2d3ccab))
assert ins[0x36c2030].operands[1].size == 8


def expected(outer, inner, pos, data):
    if outer != outer_tag:
        return "Ok(OtherAction)"
    if inner & 0xffffffff == inner_tag:
        return "Ok(RejectInnerAction)"
    # MOVD zeros the high lanes of both tails. AND folds the four
    # comparison bits for bytes 16..19 into lanes 0..3.
    bits = (1 << 20) - 1
    if pos < 20:
        bits ^= 1 << pos
    if (bits & ((bits >> 16) | 0xfff0) & 0xffff) != lanes:
        return "Ok(SignerMismatch)"
    idx = alias if inner < bias else inner - bias
    if idx >= len(data):
        return "Err(OutsideRecoveredDomain)"
    if data[idx] & mask != wanted:
        return "Ok(RejectInnerAction)"
    return "Ok(LookupAccount)"


with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libnode115_action_admission_binding.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    sp.run(rust + ["--crate-type=rlib", "--crate-name=node115_action_admission_binding",
                   "src/node115-action-admission-binding/lib.rs", "-o", lib], check=True)
    sp.run(rust + [packet / "probe.rs", "--extern", f"node115_action_admission_binding={lib}",
                   "-o", exe], check=True)
    rows = sp.check_output([exe], text=True).splitlines()

cases = {}
for row in rows:
    outer, inner, pos, outcome = row.split()
    key = int(outer), int(inner), int(pos)
    assert expected(*key, classes) == outcome, row
    cases[key] = outcome
assert len(cases) == len(rows) == 3 * 230 * 21
print("Rust vs static CFG", len(cases), sorted(Counter(cases.values()).items()))
# Feed a corrupt table to the comparison after authentication, without rehashing.
for index in (0, 20, 52):
    corrupt = bytearray(classes)
    corrupt[index] ^= 2
    differences = [key for key, result in cases.items() if expected(*key, corrupt) != result]
    print("class bit 1 flipped at", index, "differences", len(differences), differences[:1])
    assert len(differences) == {0: 1, 20: 135, 52: 0}[index]
