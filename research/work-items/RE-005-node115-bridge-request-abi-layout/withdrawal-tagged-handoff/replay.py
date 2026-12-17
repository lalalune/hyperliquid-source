"""Trace withdrawal argument origins across the direct call."""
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
for start in [0x44d7210, 0x368acd0, 0x3cddd50]:
    fde, = [f for f in fdes if f["start"] == start]
    off = text["offset"] + start - text["address"]
    body = data[off:off + fde["end"] - start]
    print("FDE", hex(start), hex(fde["end"]), hex(off), hashlib.sha256(body).hexdigest())
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    for i in instructions:
        ops[i.address] = i
        if any(lo <= i.address < hi for lo, hi in [
            (0x44d7227,0x44d72ad),(0x44d74a0,0x44d7507),(0x44d76b9,0x44d7773),
            (0x44d77aa,0x44d77ca),(0x368acd0,0x368ad6c),(0x368ade6,0x368ae2a),
            (0x368ae56,0x368aee0),(0x368b4fb,0x368b541),(0x3cddd50,0x3cddd73)]):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

def origins():
    # 0..127 caller, 128..239 reply, 240 constant one.
    caller = [None]*552
    callee = [None]*808
    mem = {"rsp":caller, "r8":list(range(128)), "rbp":list(range(108,128))}
    regs = {}

    def moves(lo, hi):
        for va, i in sorted(ops.items()):
            if not lo <= va < hi:
                continue
            assert i.mnemonic.startswith("mov")
            dst, src = i.operands
            if src.type == CS_OP_MEM:
                base = mem[i.reg_name(src.mem.base)]
                pos = src.mem.disp
                regs[dst.reg] = base[pos:pos+src.size]
            else:
                assert i.reg_name(dst.mem.base) == "rsp"
                pos = dst.mem.disp
                assert len(regs[src.reg]) == dst.size
                mem["rsp"][pos:pos+dst.size] = regs[src.reg]

    moves(0x44d7227,0x44d7270)
    moves(0x44d728d,0x44d72ad)
    caller[:112] = range(128,240)
    moves(0x44d74a4,0x44d74be)
    moves(0x44d74c9,0x44d7507)
    moves(0x44d76bd,0x44d76dd)
    tag = ops[0x44d76dd]
    assert tag.operands[1].imm == ops[0x368ad1e].operands[1].imm == 1
    caller[tag.operands[0].mem.disp] = 240
    moves(0x44d76e5,0x44d773b)
    for va in (0x44d773e,0x44d7746,0x44d774e,0x44d7756):
        i = ops[va]
        mem[i.reg_name(i.operands[0].reg)] = caller[i.operands[1].mem.disp:]
    assert ops[0x44d7765].operands[0].imm == 0x368acd0
    saved = {}
    for va in (0x368ace1,0x368ace9,0x368acf1):
        i = ops[va]
        saved[i.operands[0].mem.disp] = mem[i.reg_name(i.operands[1].reg)]
    mem["rsp"] = callee
    assert mem["r8"][0] == 240
    moves(0x368ad22,0x368ad36)
    moves(0x368ad4e,0x368ad6c)
    moves(0x368ae04,0x368ae28)
    moves(0x368ae5e,0x368ae7e)
    for va, end in [(0x368ae7e,0x368ae9d),(0x368ae9d,0x368aebc)]:
        mem["rax"] = saved[ops[va].operands[1].mem.disp]
        moves(va+ops[va].size,end)
    moves(0x368b4fb,0x368b51f)
    assert ops[0x368b537].operands[0].imm == 0x3cddd50
    auxiliary = saved[ops[0x368b52f].operands[1].mem.disp][:72]
    payload = callee[0x1a0:0x1c0]
    assert payload == callee[0x200:0x220]
    result = callee[640:668]+callee[160:188]+[240]+payload+auxiliary
    assert None not in result
    assert sorted(result) == list(range(128))+list(range(130,162))+[240]
    return result

mapping = origins()
print("outer nested tagged auxiliary origins", mapping)
assert ops[0x44d77c0].operands[1].imm == 0x94
for va in (0x44d76d5,0x44d76e5,0x368ad27,0x368aea8):
    old = ops[va]
    raw = bytearray(old.bytes)
    assert old.disp_size
    raw[old.disp_offset] ^= 1
    ops[va] = next(md.disasm(bytes(raw), va))
    try:
        origins()
    except AssertionError:
        print("rejected displacement",hex(va),raw.hex())
    else:
        raise ValueError("undetected corruption")
    ops[va] = old

rows = [bytes(range(128))+b"\xa2\x01"+bytes(range(2,112))]
for bit in range(240*8):
    if 60 <= bit < 64 or 1024 <= bit < 1040:
        continue
    row = bytearray(240)
    row[128:130] = b"\xa2\x01"
    row[bit//8] |= 1 << (bit%8)
    rows.append(bytes(row))
answers = [bytes((row+b"\1")[j] for j in mapping) for row in rows]
print("cases",len(rows),"sample",answers[0].hex())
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
