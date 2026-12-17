"""Trace byte origins through selected straight-line copy groups only."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 node #115", digest)
sec = sections(data)
text = next(s for s in sec if s["name"] == ".text")
_, fdes = eh_frame_records(data, sec)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ops = {}
for start in [0x44d7210, 0x35be450, 0x35be980]:
    fde, = [f for f in fdes if f["start"] == start]
    off = text["offset"] + start - text["address"]
    body = data[off:off + fde["end"] - start]
    print("FDE", hex(start), hex(fde["end"]), hex(off), hashlib.sha256(body).hexdigest())
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    for i in instructions:
        ops[i.address] = i
        if (start != 0x44d7210 and i.address < start+0x90 or
                0x44d7227 <= i.address <= 0x44d72a5 or
                0x44d74be <= i.address <= 0x44d75b5 or
                0x44d762c <= i.address <= 0x44d76b3 or
                0x44d773b <= i.address <= 0x44d7765):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, *([i.op_str] if i.op_str else []))
rel, = [line for line in subprocess.check_output(["readelf", "-rW", target],
         text=True).splitlines() if line.startswith("00000000064dfb50 ")]
assert "R_X86_64_GLOB_DAT" in rel and "memcmp@" in rel
print(rel)
for start, call, addr, eq, size in [(0x35be450,0x44d75ac,0x35be472,0x35be4a0,0x35be4bd),
                                     (0x35be980,0x44d76aa,0x35be9a2,0x35be9d0,0x35be9ed)]:
    assert ops[call].mnemonic == "call" and ops[call].operands[0].imm == start
    i = ops[addr]
    assert i.address+i.size+i.operands[1].mem.disp == 0x64dfb50
    assert ops[size].op_str == "edx, 0x14"
    assert ops[eq].op_str == "rbp, qword ptr [r13 - 8]"
    assert ops[eq+4].mnemonic == "seta" and ops[eq+7].mnemonic == "sbb"

def origins():
    stack = [None]*0x228
    regs = {}
    def copy(lo, hi):
        for va, i in ops.items():
            if not lo <= va < hi:
                continue
            assert i.mnemonic in ("mov", "movups", "movdqu", "movdqa")
            dst, src = i.operands
            if src.type == CS_OP_MEM:
                base = i.reg_name(src.mem.base)
                source = {"rsp": stack, "r8": range(128),
                          "rbp": range(ops[0x44d7289].operands[1].mem.disp,128)}[base]
                pos = src.mem.disp
                regs[dst.reg] = list(source[pos:pos+src.size])
            else:
                assert i.reg_name(dst.mem.base) == "rsp"
                pos = dst.mem.disp
                assert len(regs[src.reg]) == dst.size
                stack[pos:pos+dst.size] = regs[src.reg]
    copy(0x44d7227,0x44d722e)
    copy(0x44d728d,0x44d72ad)
    # Across intervening calls retain only the callee-saved first word.
    reg = ops[0x44d7227].operands[0].reg
    regs = {reg: regs[reg]}
    copy(0x44d74e9,0x44d7577)
    result = []
    for va, original in [(0x44d75a4,0x44d773e),(0x44d76a2,0x44d7746)]:
        a, b = [ops[v].operands[1].mem.disp for v in (va,original)]
        assert stack[a:a+28] == stack[b:b+28]
        assert None not in stack[a:a+28] and stack[a+28:a+32] == [None]*4
        result.extend(stack[a:a+28])
    return result

mapping = origins()
print("outer then nested R8 indices", mapping)
for va in (0x44d7507,0x44d7567):
    old = ops[va]
    raw = bytearray(old.bytes)
    raw[old.disp_offset] ^= 8
    ops[va] = next(md.disasm(bytes(raw), va))
    try:
        origins()
    except AssertionError:
        print("rejected displaced copy", hex(va), raw.hex())
    else:
        raise ValueError("missed displacement")
    ops[va] = old

rows = [bytes(range(128))] + [(1 << n).to_bytes(128,"little")
                             for n in range(1024) if n not in range(60,64)]
answers = [bytes(row[i] for i in mapping) for row in rows]
print("sample prefixes", answers[0].hex(), "rows", len(rows))
with tempfile.TemporaryDirectory(dir="work") as tmp:
    for opt in ("0", "3"):
        lib = Path(tmp) / "libabi.rlib"
        exe = Path(tmp) / "probe"
        cmd = ["rustc", "--edition=2021", "-C", "opt-level="+opt]
        subprocess.run(cmd + ["--crate-type=rlib", "--crate-name=node115_bridge_request_abi",
                       "src/node115-bridge-request-abi/src/lib.rs", "-o", lib], check=True)
        subprocess.run(cmd + [here/"probe.rs", "--extern", f"node115_bridge_request_abi={lib}",
                              "-o", exe], check=True)
        output = subprocess.check_output([exe], input=b"".join(rows))
        assert output == b"".join(answers)
        print("opt", opt, "equal", len(output), hashlib.sha256(output).hexdigest())
