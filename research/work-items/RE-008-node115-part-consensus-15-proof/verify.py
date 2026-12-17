"""Run from repository root. Only independently compiled Rust is executed."""
import hashlib
import itertools
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError("wrong node")
print("node115", digest)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
with target.open("rb") as f:
    elf = ELFFile(f)
    def read(va, n):
        f.seek(next(elf.address_offsets(va, n)))
        return f.read(n)

    # This image's .eh_frame uses signed pcrel 32-bit initial locations.
    for addr, start, length in [
        (0xf9c640, 0x5822370, 43), (0xf9c654, 0x58223a0, 43),
        (0xf9c7d4, 0x5822b90, 180), (0x137ede4, 0x5823db0, 1073),
        (0xfbb694, 0x5966cd0, 301),
    ]:
        rel, size = struct.unpack("<iI", read(addr + 8, 8))
        if (addr + 8 + rel, size) != (start, length):
            raise ValueError("FDE range")
        body = read(start, size)
        block = {i.address: i for i in md.disasm(body, start)}
        if sum(i.size for i in block.values()) != size:
            raise ValueError("incomplete decode")
        for i in block.values():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                if i.operands[0].imm not in block:
                    raise ValueError("branch off instruction boundary")
        ins.update(block)
        print(f"FDE {addr:x} {start:x}+{size} {hashlib.sha256(body).hexdigest()}")
    arm = 0x935c44 + struct.unpack("<i", read(0x935c48, 4))[0]
    print(f"table[1] -> {arm:x}")

def check(condition):
    if not condition:
        raise ValueError("unexpected instruction relation")

def imm(pc, mnemonic):
    i = ins[pc]
    check(i.mnemonic == mnemonic and i.operands[-1].type == cs.CS_OP_IMM)
    return i.operands[-1].imm

check(arm == 0x5823f00 and imm(arm + 10, "call") == 0x5966cd0)
check(imm(0x5823f18, "je") == 0x5823ea0)
calls = [i for pc, i in ins.items() if pc >= 0x5966cd0 and i.mnemonic == "call"]
check([i.operands[0].imm for i in calls] == [0x58223a0] + [0x5822b90]*5 + [0x5822370])
loads = [i for pc, i in ins.items() if pc >= 0x5966cd0 and i.op_str.startswith("rdx, qword ptr [r15")]
check([i.operands[1].mem.disp for i in loads] == list(range(32, 72, 8)))
for pc, i in sorted(ins.items()):
    if (pc in (0x5823ddf, 0x5823de8, 0x5823def, 0x5823df3, 0x5823df6,
               arm, arm+5, arm+10, arm+15, arm+20, arm+24, 0x5823ea0,
               0x5823eb9, 0x5823ebc, 0x5823ecb, 0x5966cfa, 0x5966d93)
        or i in calls or i in loads or
        (pc < 0x5823db0 and i.mnemonic in ("cmp", "inc", "add", "shr", "jne", "jae"))):
        print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

fixed = imm(0x5823ddf, "mov") + imm(0x58223aa, "add") + imm(0x582237a, "add")
check(ins[0x5822ba7].mnemonic == "inc")
mid = imm(0x5822b98, "jae")
wide = imm(mid+7, "jae")
check(imm(wide+4, "jne") == 0x5822c11)

def width(v, first):
    if v < first:
        return 1
    if v < imm(mid, "cmp"):
        return imm(0x5822bd5, "add")
    if v >> imm(wide, "shr"):
        return imm(0x5822c27, "add")
    return imm(0x5822c01, "add")

values = (0, 250, 251, 65535, 65536, 2**32-1, 2**32, 2**64-1)
frames = list(itertools.product(values, repeat=5))
data = "".join(" ".join(map(str, row))+"\n" for row in frames)
def expected(first):
    sizes = {v: width(v, first) for v in values}
    return [fixed + sum(sizes[v] for v in row) for row in frames]

reference = expected(imm(0x5822b91, "cmp"))
build = Path("work/c15build")
subprocess.run(["cargo", "+1.95.0", "build", "-q", "--locked", "--offline", "-j2",
                "--manifest-path", "src/node115-nested-certificate-decision/Cargo.toml",
                "--target-dir", build], check=True)
name = "node115_nested_certificate_decision"
probe = build/"capacity"
subprocess.run(["rustc", "+1.95.0", "--edition=2024", packet/"probe.rs",
                "-L", f"dependency={build}/debug/deps", "--extern",
                f"{name}={build}/debug/lib{name}.rlib", "-o", probe], check=True)
rows = subprocess.check_output([probe], input=data, text=True).splitlines()
check(len(rows) == len(reference))
def differences(sizes):
    return sum(r != f"{n} {n}" for r, n in zip(rows, sizes))

print("frames", len(rows), "range", min(reference), max(reference), "mismatches", differences(reference))
check(differences(reference) == 0)
# Corrupt a scratch instruction and rerun the comparison without the digest guard.
pc = 0x5822b91
bad = bytearray(ins[pc].bytes)
bad[3] ^= 1
ins[pc] = next(md.disasm(bytes(bad), pc))
mutant = expected(imm(pc, "cmp"))
print("mutated cmp", bad.hex(), "mismatches", differences(mutant))
check(differences(mutant) == 8**5 - 7**5)
