"""Static extraAgents collector and wire fields."""
import hashlib, json, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

assert __debug__
raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
log = lambda *args: print(*args, file=sys.stderr)
log("RE-012 #3921 #115", digest)
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True
frames = {int(l.split()[0],16):l for l in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]}
def trace(start, *ranges):
    line = frames[start]
    log(line)
    stop = int(line.split()[1],16)
    code = list(cs.disasm(raw[start-4096:stop-4096],start))
    assert code[-1].address + code[-1].size == stop
    for i in code:
        if any(a <= i.address < b for a,b in ranges):
            log(hex(i.address),i.bytes.hex(),i.mnemonic + (" "+i.op_str if i.op_str else ""))
    return {i.address:i for i in code}

import struct
sys.path.insert(0,"research/work-items/RE-012-node115-vault-summaries-cache-read")
import emulate as E
X = E.X
img = X.Image(raw)
def collect(rows, patches=None, miss=False):
    em = E.Emulator(img, patches)
    m = em.m
    mem = m.memory
    src = em._bump(56*len(rows))
    state = em._bump(0x4700)
    ctx = em._bump(24)
    key = em._bump(20)
    owner = em._bump(56)
    mem.put_bytes(key,bytes(19)+bytes([int(miss)]))
    mem.put_bytes(state+0x46a8,struct.pack('<QQQ',1,owner,1))
    mem.put_bytes(owner,struct.pack('<QQQ',len(rows),src,len(rows))+bytes(32))
    for j,(name,address,date,sec,ns) in enumerate(rows):
        buf = name.encode()
        ptr = em._bump(len(buf))
        mem.put_bytes(ptr,buf)
        mem.put_bytes(src+j*56,struct.pack('<QQQIII20s',len(buf),ptr,len(buf),date,sec,ns,address))
    m.real = frozenset([0x4716a30,0x294a930])
    m.run(0x2b7c650,{X.RDI:ctx,X.RSI:state,X.RDX:key})
    dst = mem.read(ctx+8,8)
    count = ctx+16
    out = []
    for j in range(mem.read(count,8)):
        p = dst+64*j
        tag = mem.read(p,8)
        assert tag in (0,1)
        def load(ptr,n):
            return bytes(mem.read(ptr+i,1) for i in range(n))
        out.append((load(mem.read(p+24,8),mem.read(p+32,8)).decode(),
                    '0x'+load(p+40,20).hex(),mem.read(p+8,8) if tag else None))
    return out
g = trace(0x2a4f580,(0x2a4f6a6,0x2a4f6d6),(0x2a4f800,0x2a4f811))
trace(0x2b7c650,(0x2b7c65e,0x2b7c6b0),(0x2b7c6e2,0x2b7c732))
trace(0x4716a30,(0x4716a3b,0x4716a85),(0x4716ad3,0x4716ade))
trace(0x294a930,(0x294a981,0x294aaf4))
w = trace(0x2efb080,(0x2efb0d1,0x2efb0d6))
arr = trace(0x2eb9ac0,(0x2eb9ae7,0x2eb9b50),(0x2eb9b85,0x2eb9b89))
obj = trace(0x2ed7770,(0x2ed7790,0x2ed7815))
opt = trace(0x2ec8740,(0x2ec87c7,0x2ec8824))
trace(0x2eac1f0,(0x2eac1fe,0x2eac24e))
for frame,site,dest in [(g,0x2a4f6d1,0x2b7c650),(g,0x2a4f80c,0x2b7c650),
                        (w,0x2efb0d1,0x2eb9ac0),(arr,0x2eb9b01,0x2ed7770),
                        (arr,0x2eb9b46,0x2ed7770),(obj,0x2ed77bc,0x2ebc990),
                        (obj,0x2ed77e6,0x2ec45d0),(obj,0x2ed780b,0x2ec8740),
                        (opt,0x2ec87f6,0x2eac1f0)]:
    assert frame[site].mnemonic == "call" and frame[site].operands[0].imm == dest
assert opt[0x2ec8815].operands[1].imm.to_bytes(4,"little") == b'null'
fields = []
for site,size in [(0x2ed77ab,0x2ed77b7),(0x2ed77d5,0x2ed77e1),(0x2ed77f7,0x2ed7803)]:
    i = obj[site]
    p = site+i.size+i.operands[1].mem.disp
    fields.append(raw[p:p+obj[size].operands[1].imm].decode())
    log(hex(p),fields[-1])
samples = [(0,0,0),(0,123,456),(E.date_word(1969,365),86399,999999999),
           (E.date_word(1970,1),0,999999),(E.date_word(1970,1),0,1000000)]
for y,d in [(-262144,1),(-401,120),(0,1),(1900,60),(2000,60),(2100,60),(2024,366),(262143,365)]:
    for flags in [0,15]:
        samples.append((E.date_word(y,d)|flags,86399,1999999999))
assert samples == [tuple(map(int,l.split())) for l in Path(__file__).with_name("dates.tsv").read_text().splitlines()]
rows = [(['','Å"\n','a','z'][j%4], bytes([255-j])+bytes(18)+bytes([j]), *sample)
        for j,sample in enumerate(samples)]
def emit(values):
    print(200,json.dumps([dict(zip(fields,v)) for v in values],ensure_ascii=False,separators=(',',':'), sort_keys=True))
emit(collect([]))
emit(collect(rows, miss=True))
base = collect(rows)
assert len(base) == len(rows)
emit(base)
print('422')
for site,byte in [(0x294aa96,0x75),(0x294aa10,0x4f),(0x294a9fc+3,0xe9),
                  (0x4716a81,0x74),(0x294aaeb,0x74)]:
    assert raw[site-4096] != byte
    assert collect(rows,{site:byte}) != base
    log('mutation rejected',hex(site),hex(byte))
