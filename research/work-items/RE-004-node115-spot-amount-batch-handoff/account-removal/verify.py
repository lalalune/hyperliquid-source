import hashlib, random, subprocess, sys
from collections import Counter
from pathlib import Path
import capstone as cs

elf = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(elf).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("capstone", cs.__version__)

def ins(pc, name):
    i = next(md.disasm(elf[pc-4096:pc-4096+15], pc))
    assert i.mnemonic == name
    return i.operands[-1]

def imm(pc, name):
    return ins(pc, name).imm

assert imm(0x2d2d195,"call") == imm(0x2d2d7d6,"call") == 0x24c55a0
assert imm(0x2d2d7f5,"call") == 0x24cddc0 and imm(0x24cddf6,"imul") == 56
assert imm(0x2d2d762,"call") == 0x243f9d0 and imm(0x243fac7,"call") == 0x26e10e0
assert ins(0x26e1130,"dec").mem.disp == 16
assert imm(0x2d2d6a9,"cmp") == 0 and imm(0x2d2d6ae,"je") == 0x2d2d743
absent = imm(0x2d2d610,"cmp")
error = imm(0x2d2d616,"mov")
bound = imm(0x2d2d772,"cmp")
ins(0x2d2d776,"setb")
assert (absent,error,bound,imm(0x2d2d83c,"call")) == (2,212,32,0x236de50)
rng = random.Random(3908)
raw, expected = bytearray(), bytearray()
stats = Counter()
for tree in (0,1):
    for n in (0,1,2,30,31,32,33,34,63,64):
        for trial in range(96):
            mode = trial % 8
            index = (0,n//2,max(n-1,0))[trial//8%3]
            prefix = rng.randbytes(19)
            account = prefix + bytes([2*index + (mode==0)])
            query = int(mode==1)
            raw.extend(bytes([tree,n,rng.randrange(n+1),query])+account)
            records = {}
            for i in range(n):
                addr = prefix + bytes([2*i])
                kind = rng.randrange(2)
                size = (1,1,1,1,1,2,32,33)[mode] if addr==account else 1
                raw.extend(addr+bytes([kind,size]))
                values = {}
                for j in range(size):
                    v = bytearray(rng.randbytes(104))
                    v[34] = absent if addr==account and mode==2 else 0
                    values[j] = v
                    raw.extend(v)
                records[addr] = [kind,values]
            v = None
            if account in records:
                row = records[account]
                v = row[1].pop(query,None)
                if len(row[1]) < 32:
                    row[0] = 0
            variant = tree
            if v is None or v[34]==absent:
                expected.extend(error.to_bytes(2,"little"))
                stats["niche" if v else "miss"] += 1
            else:
                empty = not row[1]
                expected.extend(bytes([0,empty])+v)
                stats["erase" if empty else "retain"] += 1
                if empty:
                    del records[account]
                    if tree and len(records)<bound:
                        variant = 0
                        stats["demote"] += 1
            expected.extend([variant,len(records)])
            for addr,(kind,values) in records.items():
                expected.extend(addr+bytes([kind,len(values)]))
                for key,value in values.items():
                    expected.extend(key.to_bytes(8,"little")+value)
actual = subprocess.check_output([sys.argv[1]],input=raw)
print(stats,"input",hashlib.sha256(raw).hexdigest(),"output",len(actual),hashlib.sha256(actual).hexdigest())
if actual != expected:
    raise SystemExit("mismatch byte "+str(next((i for i,(x,y) in enumerate(zip(actual,expected)) if x!=y),min(len(actual),len(expected)))))
print("matched 1920 removals")
