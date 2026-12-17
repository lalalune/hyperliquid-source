"""Static reply byte origins and branch fixtures, no ELF execution."""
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
for start in [0x44d7210, 0x1536a90, 0x36ca5b0]:
    fde, = [f for f in fdes if f["start"] == start]
    off = text["offset"] + start - text["address"]
    body = data[off:off + fde["end"] - start]
    print("FDE", hex(start), hex(fde["end"]), hex(off), hashlib.sha256(body).hexdigest())
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    for i in instructions:
        ops[i.address] = i
        if (0x44d7221 <= i.address <= 0x44d7224 or 0x44d73ac <= i.address < 0x44d73dc
                or 0x44d740e <= i.address < 0x44d74e9 or 0x44d75d9 <= i.address < 0x44d762c):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
relocs = subprocess.check_output(["readelf", "-rW", target], text=True).splitlines()
for va, dest in [(0x44d73c1, 0x1536a90), (0x44d749a, 0x36ca5b0)]:
    i = ops[va]
    addr = va + i.size + i.operands[0].mem.disp
    line, = [x for x in relocs if x.startswith(f"{addr:016x} ")]
    assert i.mnemonic == "call" and "R_X86_64_RELATIVE" in line and int(line.split()[-1],16) == dest
    print(line)

def trace():
    # Tokens identify bytes from the first and second reply respectively.
    stack = [None]*512
    stack[112:133] = range(21)
    output = [None]*112
    regs = {}
    def moves(lo, hi):
        for va, i in ops.items():
            if not lo <= va < hi:
                continue
            assert i.mnemonic.startswith("mov")
            dst, src = i.operands
            if src.type == CS_OP_MEM:
                assert i.reg_name(src.mem.base) == "rsp"
                pos = src.mem.disp
                regs[i.reg_name(dst.reg).lstrip("re")] = stack[pos:pos+src.size]
            else:
                buf = {"rbx":output, "rsp":stack}[i.reg_name(dst.mem.base)]
                pos = dst.mem.disp
                val = regs[i.reg_name(src.reg).lstrip("re")][:dst.size]
                assert len(val) == dst.size
                buf[pos:pos+dst.size] = val
    moves(0x44d740e,0x44d744e)
    addr = []
    for va in [0x44d744e,0x44d7460]:
        src = ops[va].operands[1]
        addr += stack[src.mem.disp:src.mem.disp+src.size]
    assert addr == list(range(1,21))
    stack[:112] = range(112)
    moves(0x44d74a0,0x44d74be)
    moves(0x44d74c9,0x44d74e9)
    moves(0x44d75d9,0x44d7627)
    assert output == list(range(112))
    assert stack[432:464] == list(range(2,34))
    return addr, output, stack[432:464]

addr, forwarded, kept = trace()
print("address",addr,"forward",forwarded,"payload",kept)
for va in (0x44d741b,0x44d75de,0x44d74a9):
    old = ops[va]
    raw = bytearray(old.bytes)
    raw[old.disp_offset] ^= 1
    ops[va] = next(md.disasm(bytes(raw), va))
    try:
        trace()
    except AssertionError:
        print("rejected offset", hex(va),raw.hex())
    else:
        raise ValueError("undetected corruption")
    ops[va] = old
assert ops[0x44d73cc].op_str == "0x44d740e" and ops[0x44d73cc].mnemonic == "jne"
assert ops[0x44d7480].mnemonic == "je" and ops[0x44d747b].operands[1].imm == 65535
assert ops[0x44d74c3].mnemonic == "jne" and ops[0x44d74c3].op_str == "0x44d75d9"
def answer(row):
    want, first, second = row[:20], row[20:41], row[41:]
    out = bytearray([204]*112)
    result = bytes(32)
    called = ok = False
    if first[0] == ops[0x44d73c7].operands[1].imm:
        out[:2] = ops[0x44d73d3].operands[1].imm.to_bytes(2,"little")
        pos = ops[0x44d73ce].operands[1].mem.disp - 112
        out[8:16] = first[pos:pos+8]
    elif bytes(first[j] for j in addr) != want:
        out[:2] = ops[0x44d7482].operands[1].imm.to_bytes(2,"little")
    else:
        called = True
        if int.from_bytes(second[:2],"little") == ops[0x44d74be].operands[1].imm:
            ok = True
            result = bytes(second[j] for j in kept)
        else:
            out[:] = bytes(second[j] for j in forwarded)
    return bytes([called,ok])+out+result
a = bytes(range(20))
rows = [a+b"\0"+a+t.to_bytes(2,"little")+bytes(range(2,112)) for t in range(65536)]
rows += [a+bytes([t])+a+bytes(112) for t in range(256)]
rows += [a+b"\0"+bytes(x^y for x,y in zip(a,(1<<b).to_bytes(20,"little")))+bytes(112) for b in range(160)]
answers = list(map(answer,rows))
print("cases",len(rows))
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
