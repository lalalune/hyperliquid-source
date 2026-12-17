"""Run from repo root. Static linked VAs only. Execute only our Cargo test."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("requires Python assertions")
elf = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(elf.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3911 node115", digest)
print(sys.version.split()[0], "capstone", capstone.__version__)
for cmd in (["readelf", "--version"], ["rustc", "+1.95.0", "-V"]):
    print(subprocess.check_output(cmd, text=True).splitlines()[0])

start, end = 0x2b7a290, 0x2b7b523
frames = subprocess.check_output(["readelf", "-wf", elf], text=True).splitlines()
for a, b in [(start, end), (0x141e264, 0x141e279), (0x6355900, 0x63577e2),
             (0x635de30, 0x635ded5), (0x477e950, 0x477f036), (0x477f040, 0x477f746)]:
    row, = [r for r in frames if "FDE cie=" in r and f"pc={a:016x}..{b:016x}" in r]
    print(row)

with elf.open("rb") as f:
    binary = ELFFile(f)
    offset, = binary.address_offsets(start, end-start)
    f.seek(offset)
    body = bytearray(f.read(end-start))
    relocs = {}
    for r in binary.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8 and r["r_info_sym"] == 0:
            relocs[r["r_offset"]] = r["r_addend"]

cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True

def decode(data):
    lines = {i.address: i for i in cs.disasm(bytes(data), start)}
    last = lines[max(lines)]
    assert last.address + last.size == end
    return lines

ins = decode(body)
print("sender instructions", len(ins))
base = 0x2b7a000
for lo, hi in [(0x366, 0x451), (0x514, 0x58d), (0x930, 0x945),
               (0x98e, 0x9a8), (0x1402, 0x1404)]:
    for addr, i in ins.items():
        if base+lo <= addr < base+hi:
            print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

for site, target in [(0x39d, 0x6355900), (0x3f5, 0x6355900), (0x524, 0x6355900),
                     (0x433, 0x477e950), (0x562, 0x477f040), (0x57d, 0x635de30),
                     (0x93a, 0x141e264), (0x99d, 0x141e264)]:
    i = ins[base+site]
    assert i.mnemonic == "call" and i.bytes[:2] == b"\xff\x15"
    slot = i.address + i.size + i.disp
    assert relocs[slot] == target
    print(f"{i.address:x} via {slot:x} RELATIVE {target:x}")

def failures(lines):
    def imm(pc, op):
        i = lines[base+pc]
        assert (i.mnemonic+" "+i.op_str).startswith(op+" ")
        assert i.operands[-1].type == capstone.CS_OP_IMM
        return i.operands[-1].imm
    for pc, dest in [(0x3a6, 0x930), (0x3fe, 0x98e), (0x52d, 0x995)]:
        assert lines[base+pc-3].op_str == "rax, rax"
        assert lines[base+pc-3].mnemonic == "test"
        assert imm(pc, "je") == base+dest
    for pc, dest in [(0x993, 0x99a), (0x44c, 0x57b), (0x940, 0x1402), (0x9a3, 0x1402)]:
        assert imm(pc, "jmp") == base+dest
    assert lines[base+0x1402].mnemonic == "ud2"
    assert lines[base+0x935].op_str == "rsi, qword ptr [rsp + 0x40]"
    assert lines[base+0x99a].op_str == "rsi, r14"
    assert imm(0x3df, "jae") == base+0x514
    cutoff = imm(0x3d8, "cmp r13,")
    for n in (65534, 65535):
        # High half of the reciprocal multiply, followed by the second shift.
        product = n * imm(0x366, "mov ecx,")
        q = ((product >> imm(0x377, "shr rax,")) * imm(0x37b, "movabs rcx,")) >> 64
        cap = (q >> imm(0x38b, "shr r14,")) + lines[base+0x38f].disp
        yield n, 0, cap, imm(0x930, "mov edi,")
        size, arg, release, fail = ((0x3e5, 0x3f0, 0x447, 0x98e) if n < cutoff
                                    else (0x514, 0x51f, 0x576, 0x995))
        length = imm(size, "mov r14d,")
        assert length == imm(arg, "mov esi,") == imm(release, "mov esi,")
        yield n, 1, length, imm(fail, "mov edi,")

cmd = ("cargo +1.95.0 test --offline --locked --manifest-path "
       "src/node115-tcp-compression-plan/Cargo.toml --test encode -- --nocapture")
print(cmd)
out = subprocess.check_output(cmd.split(), text=True, env=dict(
    os.environ, CARGO_BUILD_JOBS="2", CARGO_TARGET_DIR=str(Path("work/t05-target").resolve())))
print(out.strip())
actual = [tuple(map(int, r.split()[1:])) for r in out.splitlines() if r.startswith("null ")]
assert actual == list(failures(ins))
# Corrupt only the large null arm's mov edi,4 immediate, after authentication.
at = base+0x995-start
assert body[at:at+5] == bytes.fromhex("bf04000000")
body[at+1] = 2
bad = list(failures(decode(body)))
assert bad[:-1] == actual[:-1] and bad[-1] == (*actual[-1][:3], 2) != actual[-1]
print("PASS 4/4 native argument pairs; corrupted 0x2b7a996 rejected", bad[-1], "!=", actual[-1])
