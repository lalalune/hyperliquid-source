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
for start in [0x368acd0, 0x3cddd50]:
    fde, = [f for f in fdes if f["start"] == start]
    off = text["offset"] + start - text["address"]
    body = data[off:off + fde["end"] - start]
    print("FDE", hex(start), hex(fde["end"]), hex(off), hashlib.sha256(body).hexdigest())
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    for i in instructions:
        ops[i.address] = i
        if (0x368b41f <= i.address <= 0x368b53c or
                0x3cddd50 <= i.address <= 0x3cddd8f or
                0x3cddecd <= i.address <= 0x3cddeda or
                0x3cde0c2 <= i.address < 0x3cde1f5 or i.address == 0x3cde288):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
rel, = [line for line in subprocess.check_output(["readelf", "-rW", target],
         text=True).splitlines() if line.startswith("00000000064dfb50 ")]
assert "R_X86_64_GLOB_DAT" in rel and "memcmp@" in rel
print(rel)
assert [i.address for i in ops.values() if i.mnemonic == "call" and
        i.op_str == "0x3cddd50"] == [0x368b478, 0x368b537]
assert ops[0x368b424].op_str == "0x368b4fb"

def layout():
    load = ops[0x3cde0e5]
    assert load.address + load.size + load.operands[1].mem.disp == 0x64dfb50
    count = ops[0x3cde0ec].operands[1]
    width = ops[0x3cde11b].operands[1].imm
    assert count.size == 2 and width == ops[0x3cde13b].operands[1].imm
    assert width == 1 << ops[0x3cde0fc].operands[1].imm
    bias = -ops[0x3cde100].operands[1].imm
    stride = -ops[0x3cde134].operands[1].imm
    tail = ops[0x3cde1e3].operands[1]
    assert stride == tail.mem.disp + tail.size
    assert ops[0x3cde187].mnemonic == "sub"
    assert ops[0x3cde148].op_str == "0x3cde187"
    assert ops[0x3cde141].op_str == "0x3cde110"
    assert ops[0x3cde1eb].operands[1].imm == 1
    # Byte origins of the two outputs from the decoded transfer group.
    mem = {"r13": list(range(stride)), "rdx": list(range(stride, 2*stride)),
           "rax": [None]*(stride+8)}
    regs = {}
    for va, i in ops.items():
        if not 0x3cde194 <= va < 0x3cde1eb:
            continue
        dst, src = i.operands
        if src.type == CS_OP_MEM:
            pos = src.mem.disp
            regs[dst.reg] = mem[i.reg_name(src.mem.base)][pos:pos+src.size]
        else:
            pos = dst.mem.disp
            mem[i.reg_name(dst.mem.base)][pos:pos+dst.size] = regs[src.reg]
    assert mem["rax"][8:] + mem["r13"] == list(range(2*stride))
    assert bias + 12 * stride <= count.mem.disp < bias + 13 * stride
    return count.mem.disp, width, bias, stride

offset, width, bias, stride = layout()
print("count offset, width, bias, stride", offset, width, bias, stride)
for va in (0x3cde11b, 0x3cde134, 0x3cde198, 0x3cde1e7):
    old = ops[va]
    raw = bytearray(old.bytes)
    raw[-1] ^= 1
    ops[va] = next(md.disasm(raw, va))
    try:
        layout()
    except AssertionError:
        print("rejected", hex(va), raw.hex())
    else:
        raise ValueError("undetected corruption")
    ops[va] = old

rows, answers = [], []
for n in range(12):
    node = bytearray((i*73+n) % 256 for i in range(0x484))
    node[offset:offset+2] = n.to_bytes(2, 'little')
    for j in range(n):
        node[j*width:(j+1)*width] = bytes(31)+bytes([2*j+1])
    queries = [bytes(31)+bytes([v]) for v in range(2*n+1)]
    if n:
        queries += [bytes(k)+b'\x80'+bytes(31-k) for k in range(32)]
    for query in queries:
        aux = bytes((i+query[-1]) % 256 for i in range(72))
        rows.append(b'\1'+query+aux+node)
        result = node.copy()
        pos = 0
        value = bias
        while pos < n*width:
            stored = node[pos:pos+width]
            value += stride
            if query <= stored:
                break
            pos += width
        if pos < n*width and query == stored:
            old = node[value:value+stride]
            result[value:value+stride] = aux
            answers.append(bytes([1,pos//width])+old+result)
        else:
            answers.append(bytes([0,pos//width])+result)
print("cases", len(rows), "hits", sum(a[0] for a in answers))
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
