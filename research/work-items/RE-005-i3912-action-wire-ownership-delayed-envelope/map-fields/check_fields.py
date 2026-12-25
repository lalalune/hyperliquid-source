"""Static branch model and synthetic offline Rust comparison, RE-005."""
import itertools
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import DIGEST, Image, collect

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
print("RE-005 #115", DIGEST)
elf = Image(data)
collect(elf)  # Recheck switch, comparison immediates and both field tables.
ins = {}
for start, ranges in [
    (0x2675fd0, [(0x2676091,0x2676096)]),
    (0x1f5ab90, [(0x1f5ac6a,0x1f5acd0),(0x1f5ad23,0x1f5ad58),
                 (0x1f5ada4,0x1f5adcf),(0x1f5ae1b,0x1f5ae32),(0x1f5ae7e,0x1f5aee0),
                 (0x1f5af2c,0x1f5af56),(0x1f5afca,0x1f5afdd),(0x1f5b081,0x1f5b08c),
                 (0x1f5b0d8,0x1f5b0e4),(0x1f5b2b1,0x1f5b2cd),(0x1f5b57c,0x1f5b5d1),
                 (0x1f5b657,0x1f5b6a8),(0x1f5b888,0x1f5b906),(0x1f5bbc5,0x1f5bc07),
                 (0x1f5bc2d,0x1f5bc75),(0x1f5bc97,0x1f5bca7),(0x1f5bebf,0x1f5bf10),
                 (0x1f5bf6e,0x1f5c117)]),
    (0x2bd6070, [(0x2bd6070,0x2bd60ba)])]:
    end = elf.fdes[start]
    print("FDE",hex(start),hex(end),sha256(elf.read(start,end-start)).hexdigest())
    for i in elf.insns(start,end):
        ins[i.address] = i
        if any(a <= i.address < b for a,b in ranges):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def literal(addr, size):
    i = ins[addr]
    ptr = addr+i.size+i.operands[1].mem.disp
    raw = elf.read(ptr,size)
    print(hex(ptr),raw.hex(),raw)
    return raw

assert b'missing field' in literal(0x2bd6095,20)
assert b'duplicate field' in literal(0x1f5bfab,22)
assert ins[0x2bd60aa].operands[-1].imm == ins[0x1f5b5c4].operands[-1].imm == 0xe2
# Branch order on end-of-map. Read names from error paths, including
# the out-of-line action error which returns the sentinel above.
missing = [literal(a,n) for a,n in [(0x1f5b657,4),(0x1f5b59b,6),(0x1f5bbc5,2),
                                    (0x1f5b8c4,11),(0x1f5bc33,11)]]
keys = []
for index, branch in enumerate([0x1f5ae2c,0x1f5adc9,0x1f5ad52,0x1f5b086,0x1f5b0de,0x1f5aeda]):
    slot = 0x643b200 + 16*index
    size = int.from_bytes(elf.read(slot+8,8),'little')
    key = literal(ins[branch].operands[0].imm,size)
    assert key == elf.read(elf.ptr(slot),size)
    keys.append(key)

def model(row):
    seen, trace = set(), ''
    for key in row:
        if key in seen:
            return trace+':D'+str(keys.index(key))
        if key in keys:
            seen.add(key)
            trace += str(keys.index(key))
        else:
            trace += '6'
    return trace+':'+next(('M'+str(keys.index(k)) for k in missing if k not in seen),'ok')

rows = [list(itertools.compress(keys,[(mask>>j)&1 for j in range(6)])) for mask in range(64)]
rows += [row+[k] for row in rows for k in row]
rows += list(itertools.permutations(keys))
for key in keys:
    for j in range(len(key)):
        altered = key[:j]+b'X'+key[j+1:]
        rows.append([altered,altered,key])
inputs = b''.join(b' '.join(row)+b'\n' for row in rows)
actual = subprocess.check_output([sys.argv[1]],input=inputs).decode().splitlines()
expected = list(map(model,rows))
assert len(actual) == len(rows)
for row,a,e in zip(rows,actual,expected):
    assert a == e, (row,a,e)
print("matched",len(rows),"of",len(actual),"input sha256",sha256(inputs).hexdigest())
missing[0],missing[1] = missing[1],missing[0]
wrong = sum(model(row)!=a for row,a in zip(rows,actual))
assert wrong == 16 + 37
print("swapped user/action priority detected",wrong)
