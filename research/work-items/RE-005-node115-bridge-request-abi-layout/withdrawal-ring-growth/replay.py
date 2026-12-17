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

def sha(b):
    return hashlib.sha256(b).hexdigest()

def target_body(va, size):
    f, = [f for f in fdes if f["start"] == va]
    assert f["end"] == va+size
    off = text["offset"] + va - text["address"]
    b = data[off:off+size]
    ins = list(md.disasm(b, va))
    assert sum(i.size for i in ins) == size
    print("FDE", hex(va), hex(va+size), hex(off), sha(b))
    for i in ins:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    return b, {i.address:i for i in ins}

def tool(*args):
    return subprocess.check_output(args, text=True)

growth = 0x455cf50
wrap = 0x456f930
insert, ops = target_body(0x454a6b0,289)
assert sha(insert) == "230c26dfb3c15461f39be8be7018a226bcd1a7beccca004ff08a0852ab5e2b5b"
assert [ops[x].operands[0].imm for x in [0x454a721,0x454a752]] == [wrap,wrap]
assert 0x454a6df + ops[0x454a6d9].operands[0].mem.disp == 0x64e5e58
rawvec, alloc_ops = target_body(0x43bc210,100)
assert sha(rawvec) == "ffbdedd7e150405e3b7d47fcc268a98a5557856f77dfdb141bd67c76c2cf81e6"
assert alloc_ops[0x43bc23c].op_str == "r9d, 0x68"
dynamic = tool("readelf","-rW",target).splitlines()
for slot, name in [(0x64e5e58, "455cf50"), (0x64e65f8, "43bc210"),
                   (0x64df508, "memcpy@GLIBC_2.14"), (0x64df568, "memmove@GLIBC_2.2.5")]:
    line, = [s for s in dynamic if s.startswith(f"{slot:016x} ")]
    print(line)
    fields = line.split()
    if "@" in name:
        assert fields[2] == "R_X86_64_GLOB_DAT" and fields[4:] == [name,"+","0"]
    else:
        assert fields[2:] == ["R_X86_64_RELATIVE",name]

expected = {growth:target_body(growth,144)[0],wrap:target_body(wrap,566)[0]}
bindings = {"8grow_one17h":0x64e65f8,"memcpy":0x64df508,"memmove":0x64df568}
for build in range(2):
    with tempfile.TemporaryDirectory(dir="work") as temp:
        obj = Path(temp)/"bridge.o"
        cmd = ["rustc","--edition=2021","--crate-type=lib","-O","--emit=obj",
               "src/node115-bridge-request-abi/src/lib.rs","-o"]
        print(build,*cmd,"bridge.o")
        subprocess.run(cmd+[obj], check=True)
        binary = obj.read_bytes()
        blocks = tool("readelf","-rW",obj).split("\n\n")
        caller, = [b for b in blocks if "update_ring" in b.split("\n")[0]]
        print(caller)
        for va, token, refs in [(growth,"4grow17h",1),(wrap,"9wrap_copy17h",2)]:
            section, = [s for s in sections(binary) if s["name"].startswith(".text.")
                        and token in s["name"]]
            symbol = section["name"].split(".")[-1]
            assert caller.count(symbol) == refs
            start = section["offset"]
            raw = binary[start:start+section["size"]]
            assert len(raw) == len(expected[va])
            frames, = [b for b in blocks if ".rela.eh_frame'" in b]
            fix, = [l for l in frames.splitlines() if l.endswith(" "+section["name"]+" + 0")]
            frame_offset = int(fix.split()[0],16)-8
            record, = [l for l in tool("readelf","-wf",obj).splitlines()
                       if l.startswith(f"{frame_offset:08x} ") and " FDE " in l]
            assert record.endswith(f"pc=0000000000000000..{len(raw):016x}")
            print(record,fix,sep="\n")
            sym, = [l for l in tool("readelf","-sW",obj).splitlines()
                    if l.endswith(" "+symbol) and " FUNC " in l]
            assert int(sym.split()[2]) == len(raw) and int(sym.split()[1],16)==0
            block, = [b for b in blocks if ".rela"+section["name"]+"'" in b]
            print(sym,block,sep="\n")
            print("before",sha(raw),sum(a==b for a,b in zip(raw,expected[va])),len(raw))
            rels = [l.split() for l in block.splitlines() if "R_X86" in l]
            assert len(rels) == (3 if va == growth else 9)
            placed = bytearray(raw)
            for row in rels:
                pos = int(row[0],16)
                assert row[2]=="R_X86_64_GOTPCREL" and row[5:]==["-","4"]
                slot, = [addr for key,addr in bindings.items()
                         if key==row[4] or (key.startswith("8") and key in row[4])]
                assert placed[pos:pos+4] == bytes(4)
                placed[pos:pos+4] = (slot-4-(va+pos)).to_bytes(4,"little",signed=True)
            assert placed == expected[va]
            print("placed",hex(va),sha(placed),len(placed),placed.hex())
            for row in rels:
                pos = int(row[0],16)
                bad = placed.copy()
                bad[pos:pos+4] = (int.from_bytes(bad[pos:pos+4],"little")+8).to_bytes(4,"little")
                assert bad != expected[va]
            print("rejected shifted GOT slots",len(rels))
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
                capacity = cap
                size = n
                if miss and n >= 64:
                    result = bytes([2,0])
                    after = original
                elif miss:
                    size += 1
                    if n == cap:
                        capacity = max(4,2*cap)
                        high = cap-head
                        if head and (high <= head or capacity-cap < head):
                            new_head = capacity-high
                    if n-idx >= idx:
                        new_head = (new_head-1) % capacity
                    pos = idx*104
                    result = bytes([1,idx])
                    after = original[:pos]+bytes(31)+bytes([q])+bytes(range(72))+original[pos:]
                else:
                    offset = idx*104+32
                    result = bytes([0,idx])+values[idx]
                    after = original[:offset]+bytes(range(72))+original[offset+72:]
                result += bytes([capacity,min(size,capacity-new_head)])
                answers.append(result+after)
print("growth cases",sum(a[0]==1 and r[0]==r[2] for a,r in zip(answers,rows)))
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
