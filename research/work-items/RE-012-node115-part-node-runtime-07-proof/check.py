"""Static queue timer trace and differential against the offline Rust probe."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Enable assertions")
node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3927 #115", digest, "capstone", cs.__version__)
elf = ELFFile(node.open("rb"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def data(va, size):
    off, = elf.address_offsets(va, size)
    elf.stream.seek(off)
    return elf.stream.read(size)


frames = subprocess.check_output(["readelf", "-wf", node], text=True)
for a, b in [(0x2cc1120, 0x2cc971b), (0x2b14520, 0x2b14696), (0x5cf1ee0, 0x5cf1fbb)]:
    pc = f"pc={a:016x}..{b:016x}"
    assert frames.count(pc) == 1 and "FDE" in frames[frames.index(pc)-60:frames.index(pc)]
    print("FDE", pc, hashlib.sha256(data(a, b-a)).hexdigest())

ins = {}
for a, b in [(0x2cc50b7, 0x2cc50cb), (0x2cc5265, 0x2cc526a),
             (0x2b14541, 0x2b1458d), (0x2b145c4, 0x2b145e7),
             (0x2b14631, 0x2b1463b), (0x5cf1ee8, 0x5cf1f87)]:
    for i in md.disasm(data(a, b-a), a):
        ins[i.address] = i
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == b


def relative(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + i.disp


def edge(i, op, dest):
    assert i.mnemonic == op and i.operands[0].imm == dest


def resolve(site, dest):
    slot = relative(ins[site])
    rel, = (r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
            if r["r_offset"] == slot)
    assert rel["r_info_type"] == 8 and rel["r_addend"] == dest
    print("RELATIVE", hex(slot), hex(dest))


edge(ins[0x2cc5265], "call", 0x2b14520)
edge(ins[0x2cc50c1], "jne", 0x2cc50cb)
assert ins[0x2cc50bf].op_str == "al, al"
delays = [struct.unpack("<d", data(relative(ins[a]), 8))[0]
          for a in (0x2cc50c3, 0x2cc50b7)]
assert delays == [5, 60]
for site in (0x2b14546, 0x5cf1ef0):
    edge(ins[site], "call", 0x5c842e0)
    assert ins[site-5].op_str == "edi, 1"
assert [ins[a].mnemonic for a in (0x2b1454e, 0x2b14551, 0x2b14554,
                                   0x2b14557, 0x2b1455a)] == ["add", "seto", "test", "sets", "xor"]
edge(ins[0x2b1455c], "jne", 0x2b1457e)
edge(ins[0x2b14569], "jbe", 0x2b1458d)
resolve(0x2b14585, 0x5cf1ee0)
edge(ins[0x2b1458b], "jmp", 0x2b145e3)
edge(ins[0x5cf1eff], "jo", 0x5cf1f6e)
edge(ins[0x5cf1f09], "jb", 0x5cf1f16)
assert ins[0x5cf1f4c].op_str == "qword ptr [rbx + 0x60], r14"
assert ins[0x5cf1f50].op_str == "dword ptr [rbx + 0x68], ebp"
assert ins[0x2b14636].op_str == "xmmword ptr [r14 + 0x60], xmm0"
msg = data(relative(ins[0x5cf1f6e]), ins[0x5cf1f7c].operands[1].imm)
assert msg == b"overflow when adding duration to instant"
print(msg.decode())
rows = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
assert len(rows) == len(set(rows)) == 3072
limit = 2**63 - 1


def compare(add):
    delta = add.operands[1].imm
    assert add.mnemonic == "add" and add.reg_name(add.operands[0].reg) == "r14"
    counts = [0, 0, 0]
    misses = 0
    for row in rows:
        mode, start, fresh, actual = row.split(" ", 3)
        expiry = int(start) + int(delays[int(mode) != 0])
        if expiry <= limit:
            expected = f"1 {expiry} 999999999"
            counts[0] += 1
        elif int(fresh) + delta <= limit:
            expected = f"2 {int(fresh) + delta} 17"
            counts[1] += 1
        else:
            expected = "2 panic"
            counts[2] += 1
        misses += actual != expected
    print("delta", delta, "normal fallback panic", *counts, "mismatches", misses)
    return misses


original = ins[0x5cf1ef8]
assert compare(original) == 0
bad = bytearray(original.bytes)
bad[3] ^= 1
mutant, = md.disasm(bytes(bad), original.address)
print("corrupt input", bad.hex(), mutant.mnemonic, mutant.op_str)
assert compare(mutant) == 1024
