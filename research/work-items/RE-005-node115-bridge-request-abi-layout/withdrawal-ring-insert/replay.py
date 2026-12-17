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
for start in [0x3cddd50, 0x454a6b0]:
    fde, = [f for f in fdes if f["start"] == start]
    off = text["offset"] + start - text["address"]
    body = data[off:off + fde["end"] - start]
    print("FDE", hex(start), hex(fde["end"]), hex(off), hashlib.sha256(body).hexdigest())
    instructions = list(md.disasm(body, start))
    assert sum(i.size for i in instructions) == len(body)
    for i in instructions:
        ops[i.address] = i
        if (start == 0x454a6b0 or 0x3cddee0 <= i.address <= 0x3cddf09 or
                0x3cddfa2 <= i.address <= 0x3cde013 or
                0x3cde032 <= i.address <= 0x3cde060):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")

assert fde["end"] == 0x454a7d1
for va, value in [
    (0x3cddee8, "0x45521d0"), (0x3cddef8, "rsi, 0x40"),
    (0x3cddf03, "0x3cddfa2"), (0x3cde005, "rsi, rdx"),
    (0x3cde00e, "0x454a6b0"), (0x3cde013, "0x3cde27a"),
    (0x454a6bf, "0x454a7b8"), (0x454a6f0, "0x454a739"),
    (0x454a721, "0x456f930"), (0x454a752, "0x456f930"),
    (0x454a76a, "rax, r15, 0x68"),
]:
    assert ops[va].op_str == value
assert ops[0x454a6f0].mnemonic == "jae"
assert hashlib.sha256(body).hexdigest() == "230c26dfb3c15461f39be8be7018a226bcd1a7beccca004ff08a0852ab5e2b5b"
for j in (0x40, 0xbd, 0xbc):
    altered = bytearray(body)
    altered[j] ^= 1
    assert hashlib.sha256(altered).digest() != hashlib.sha256(body).digest()
    print("rejected modified helper byte", j)
# Static split at the first low-address key, then the midpoint reductions
# of the two target loops. Model full logical rows including unaffected data.
def search(keys, split, q):
    first, count = 0, len(keys)
    if count > split:
        if keys[split] == q:
            return 0, split
        if keys[split] < q:
            first, count = split, count-split
        else:
            count = split
    if not count:
        return 1, 0
    while count > 1:
        half = count >> 1
        if keys[first+half] <= q:
            first += half
        count -= half
    return int(keys[first] != q), first + int(keys[first] < q)

rows, answers = [], []
for cap in [0,1,2,3,4,5,7,8,11,16,32,63,64,65]:
    heads = range(max(1,cap)) if cap <= 16 else [0,1,cap//2,cap-1]
    lengths = range(cap+1) if cap <= 16 else [1,cap-1,cap]
    for head in heads:
        for n in lengths:
            keys = [bytes(31)+bytes([2*j+1]) for j in range(n)]
            values = [(j+1).to_bytes(8,"little")*9 for j in range(n)]
            original = b"".join(k+v for k,v in zip(keys,values))
            for q in range(2*n+1):
                rows.append(bytes([cap,head,n,q]))
                miss, idx = search(keys, cap-head, bytes(31)+bytes([q]))
                new_head = head
                size = n
                if miss and n >= 64:
                    result = bytes([2,0])
                    after = original
                elif miss:
                    size += 1
                    if n-idx >= idx and cap:
                        new_head = (head-1) % cap
                    pos = idx*104
                    result = bytes([1,idx])
                    after = original[:pos]+bytes(31)+bytes([q])+bytes(range(72))+original[pos:]
                else:
                    offset = idx*104+32
                    result = bytes([0,idx])+values[idx]
                    after = original[:offset]+bytes(range(72))+original[offset+72:]
                # Only compare physical split where growth is unnecessary.
                if n < cap:
                    result += bytes([min(size, cap-new_head)])
                answers.append(result+after)
print("hits, inserts, conversions", [sum(a[0]==i for a in answers) for i in range(3)])
print("cases",len(rows),"hits",sum(a[0]==0 for a in answers))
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
