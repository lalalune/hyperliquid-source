"""Offline single-ceiling check. Run from checkout root with python3."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from capstone.x86 import X86_REG_RBX, X86_REG_RIP, X86_OP_MEM, X86_OP_IMM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise SystemExit("requires assertions")
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3911 transport-08", digest, "capstone", cs.__version__)
with target.open("rb") as stream:
    elf = ELFFile(stream)
    section = elf.get_section_by_name(".text")
    bias = section["sh_offset"] - section["sh_addr"]
    relas = elf.get_section_by_name(".rela.dyn").data()

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ranges = [(0x2b780d0, 0x2b782d5), (0x2b788e0, 0x2b79e2e), (0x477f8c0, 0x4780322)]
actual = Counter((r["start"], r["end"]) for r in eh_frame_records(data)[1])
ins = {}
for a, b in ranges:
    assert actual[a, b] == 1
    body = list(md.disasm(data[bias+a:bias+b], a))
    assert sum(i.size for i in body) == b-a
    ins.update((i.address, i) for i in body)
    print(f"FDE {a:x}..{b:x} {len(body)} instructions")

# Direct intraprocedural successors with calls treated as returning.
def reachable(start):
    seen, todo = set(), [start]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        if pc == 0x2b79ace:
            continue
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == X86_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2", "int3"):
            todo.append(pc+i.size)
    return seen

path = reachable(0x2b791c6)
assert {0x2b799e9, 0x2b79aa3, 0x2b79ace} <= path
print("admit reachable (stop at transform)", len(path))
path = {pc for pc in path if 0x2b79ace in reachable(pc)}
print("can reach transform", len(path))
for pc in sorted(path):
    i = ins[pc]
    assert not {"rbx", "ebx", "bx", "bh", "bl"} & {i.reg_name(x) for x in i.regs_access()[1]}
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RBX and op.access & cs.CS_AC_WRITE:
            assert not op.mem.index and (op.mem.disp >= 0x30 or op.mem.disp + op.size <= 0x28)

for pc in (0x2b78c42, 0x2b78ec4):
    assert ins[pc].mnemonic == "call" and ins[pc].operands[0].imm == ranges[0][0]
call = ins[0x2b79ace]
assert call.mnemonic == "call" and call.operands[0].mem.base == X86_REG_RIP
slot = call.address + call.size + call.operands[0].mem.disp
assert slot == 0x64e7790
assert [(info, add) for addr, info, add in struct.iter_unpack("<QQq", relas)
        if addr == slot] == [(8, ranges[2][0])]
print(f"R_X86_64_RELATIVE {slot:x} -> {ranges[2][0]:x}")
for pc in (0x2b7892b, 0x2b7892f, 0x2b78c42, 0x2b78ec4, 0x2b79038, 0x2b7903f,
           0x2b79043, 0x2b791c6, 0x2b791ca, 0x2b799f0, 0x2b79aa3, 0x2b79aa7,
           0x2b79abd, 0x2b79ac1, 0x2b79ac5, 0x2b79ac9, 0x2b79ace,
           0x477f8d9, 0x477f8dd, 0x477f8ee, 0x477f8f9, 0x477f8fc):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

def shared(load):
    outer = ins[0x2b7903f]
    return (outer.mnemonic == "cmp" and outer.op_str == "qword ptr [rbx + 0x28], r14"
            and load.mnemonic == "mov" and load.op_str == "rcx, " + outer.op_str.split(",")[0])

load = ins[0x2b79abd]
assert shared(load)
bad = next(md.disasm(bytes(load.bytes[:-1])+b"\x30", load.address))
assert not shared(bad)
print("rejected mutated load", bad.op_str)
assert ins[0x477f8ee].op_str == "r13d, dword ptr [rsi]"
assert ins[0x477f8f9].op_str == "rcx, r13"
assert ins[0x2b791ca].mnemonic == "sete"
assert ins[0x2b79aa7].mnemonic == "je"
assert ins[0x2b79043].operands[0].imm == 0x2b791c6
assert ins[0x477f8fc].operands[0].imm == 0x4780179

def taken(pc, lhs, rhs):
    return {"jae": lhs >= rhs, "jb": lhs < rhs}[ins[pc].mnemonic]

def expected(maximum, flag, capacity):
    if not taken(0x2b79043, maximum, 6):
        return "outer"
    if flag != ins[0x2b791c6].operands[1].imm:
        return "raw"
    if taken(0x477f8fc, maximum, capacity):
        return "Limit"
    return "decoded"

def run(*args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, stdout=subprocess.PIPE,
                          check=True).stdout.strip()

out = Path("work/transport08-build")
manifest = "src/node115-tcp-stream-frame-lz4/Cargo.toml"
print(run("rustc", "+1.95.0", "--version"))
run("cargo", "+1.95.0", "build", "--offline", "--locked", "-j2", "--release",
    "--manifest-path", manifest, "--target-dir", out)
name = "node115_tcp_stream_frame_lz4"
run("rustc", "+1.95.0", "--edition=2021", Path(__file__).with_name("probe.rs"),
    "--extern", f"{name}={out}/release/lib{name}.rlib", "-L",
    f"dependency={out}/release/deps", "-o", out/"probe")
cases = [(m, f, c) for m in (0, 5, 6, 7, 8, 2**32, 2**64-1)
         for f in range(256) for c in (1, 5, 6, 7, 8, 9)]
results = run(out/"probe", stdin="".join(f"{m} {f} {c}\n" for m, f, c in cases)).splitlines()
assert len(results) == len(cases)
for case, got in zip(cases, results):
    assert got == expected(*case), (case, got, expected(*case))
print("Rust vs static gate model", len(cases), dict(Counter(results)), "mismatches 0")
