"""RE-004 #3908. Static #115 evidence and synthetic chronological queues."""
import hashlib
from pathlib import Path
import subprocess as sp
import tempfile
import capstone

p = Path(__file__).parent
node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
sha = hashlib.sha256(data).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", sha, capstone.__version__, sp.check_output(["rustc","-V"], text=True).strip())
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
frames = sp.check_output(["readelf","-wf",node], text=True).splitlines()
rel, = (x for x in sp.check_output(["readelf","-rW",node], text=True).splitlines()
        if x.startswith("00000000064df568"))
assert "memmove" in rel
print(rel)

def function(addr, prefix=None):
    row, = (s for s in frames if f"pc={addr:016x}.." in s)
    print(row)
    end = int(row.split("..")[1], 16)
    if prefix:
        end = min(end, addr+prefix)
    raw = data[addr-4096:end-4096]
    print(hex(addr), raw.hex())
    ins = list(md.disasm(raw, addr))
    assert sum(i.size for i in ins) == len(raw)
    for i in ins:
        if i.mnemonic in ("call","setb","dec","jno","ret") or any(
                k in i.op_str for k in ("0x8e","*4 + 0x60","*8 + 8",", 0x20")):
            print(hex(i.address), (i.mnemonic+" "+i.op_str).rstrip())
    return ins

def edge(ins, dest):
    assert any(i.mnemonic=="call" and i.op_str==hex(dest) for i in ins)

for pop, take, remove, leaf, collect, step in [
    (0x2dcfda0,0x26e0e60,0x1d639c0,0x1d56390,0x23451e0,0x2450bb0),
    (0x4de3d10,0x51d9930,0x4d324a0,0x4d24f70,0x5b86270,0x51e0e30),
]:
    code = function(pop)
    edge(code, take)
    edge(code, collect)
    j, = (j for j,i in enumerate(code) if i.mnemonic=="cmp" and i.op_str.endswith(", 0x20"))
    assert code[j+1].mnemonic=="setb"
    limit = code[j].operands[1].imm
    dec = function(take)
    edge(dec, remove)
    assert any(i.mnemonic=="dec" and "+ 0x10]" in i.op_str for i in dec)
    edge(function(remove), leaf)
    moves = function(leaf, 0x9c)
    assert any(i.address+i.size+i.disp==0x64df568 for i in moves)
    gather = function(collect)
    edge(gather, step)
    for offset in ("*4 + 0x60]", "*8 + 8]"):
        assert any(offset in i.op_str for i in gather)
    function(step)

def key(i):
    return ((-8192 + (318+i)*16 + 11) if i<48 else (i-47)*16+4) % 2**32

expected = []
early = late = backwards = 0
for n in range(97):
    for order in (1,37,100):
        for pos in range(n+2):
            left = max(n-pos-1,0)
            k, v = (key(pos),2**64-1-pos) if pos<n else (0,0)
            tree = int(left>=limit)
            head = key(pos+1) if left and not tree else 0
            expected.append(f"{k} {v} {tree} {left} {head}")
            early += left==limit
            late += left==limit-1
            backwards += left>1 and not tree
assert min(early, late, backwards)>0
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0","3"):
        exe = tmp+"/check"
        sp.run(["rustc","--edition=2024","-Copt-level="+opt,p/"check.rs","-o",exe],check=True)
        got = sp.check_output([exe],text=True).splitlines()
        assert got == expected
        print("opt",opt,"matched",len(got),"mutant disagreements <=32, before-pop, reversed head",
              early,late,backwards)
