"""Static withdrawal insertion controls and differential fixtures."""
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
for start, end in [(0x368acd0,0x368b9c4),(0x3cddd50,0x3cde2f9)]:
    assert any(f["start"] == start and f["end"] == end for f in fdes)
    off = text["offset"] + start - text["address"]
    body = data[off:off+end-start]
    print("FDE",hex(start),hex(end),hex(off),hashlib.sha256(body).hexdigest())
    ins = list(md.disasm(body,start))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        ops[i.address] = i
        if any(a <= i.address < b for a,b in [
            (0x368b460,0x368b485),(0x368b51f,0x368b541),
            (0x3cddd61,0x3cddd73),(0x3cde00e,0x3cde018),
            (0x3cde18a,0x3cde1f5),(0x3cde25a,0x3cde2b6)]):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")

from capstone import CS_OP_REG, CS_OP_IMM
for site in (0x368b478,0x368b537):
    assert ops[site].op_str == "0x3cddd50"
assert ops[0x3cde013].op_str == "0x3cde27a"
assert ops[0x3cde284].mnemonic == "jae"
assert ops[0x3cde1f0].op_str == "0x3cde288"

# Follow byte origins from the displaced slot through the return stores.
def origins(instructions, hit):
    mem = {"r13":list(range(72)), "rdx":[-3]*72, "rax":[-2]*80}
    regs = {}
    for i in instructions:
        a = i.address
        if not (hit and 0x3cde194 <= a <= 0x3cde1eb or
                not hit and a == 0x3cde286 or a == 0x3cde288):
            continue
        dst, src = i.operands
        if i.mnemonic == "xor":
            assert i.op_str == "ecx, ecx"
            value = [0]*4
        elif src.type == CS_OP_IMM:
            value = list(src.imm.to_bytes(dst.size,"little"))
        elif src.type == CS_OP_REG:
            value = regs[i.reg_name(src.reg)]
        else:
            pos = src.mem.disp
            value = mem[i.reg_name(src.mem.base)][pos:pos+src.size]
        assert len(value) == dst.size
        if dst.type == CS_OP_MEM:
            pos = dst.mem.disp
            mem[i.reg_name(dst.mem.base)][pos:pos+dst.size] = value
        elif i.reg_name(dst.reg) == "ecx":
            regs["rcx"] = value+[0]*4
        else:
            regs[i.reg_name(dst.reg)] = value
    if hit:
        assert mem["r13"] == [-3]*72
    return mem["rax"]

instructions = list(md.disasm(body,start))
maps = [origins(instructions,hit) for hit in (False,True)]
assert maps == [[0]*8+[-2]*72,[1]+[0]*7+list(range(72))]
for va in (0x3cde198,0x3cde1bc,0x3cde1eb):
    altered = bytearray(body)
    pos = va-start+ops[va].size-1
    altered[pos] ^= 1
    assert origins(md.disasm(bytes(altered),start),True) != maps[1]
    print("rejected changed store/tag",hex(va))
rows, answers = [], []
for n in [0,1,2,31,32,63,64,65]:
    for q in range(2*n+1):
        for fill in (0x55,0xaa):
            rows.append(bytes([n,q,fill]))
            hit = q%2
            old = bytes((j+q)%256 for j in range(72))
            done = hit or n<64
            expected = bytes([fill])*80
            if done:
                m = maps[hit]
                expected = bytes(m[:8])+bytes(fill if j==-2 else old[j] for j in m[8:])
            answers.append(bytes([done])+expected)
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
