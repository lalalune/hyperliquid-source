from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0, "tools")
import bole_rate115 as elf
import x86_115 as x

img = elf.load_image(expected="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
base = x.HEAP_BASE
ring = base+0x1000
slots = img.relative()
entry = 0x2dc13a0

class Builder(x.Machine):
    def step(self,row):
        if row.op=="calli":
            destination = self.get(row.a,8)
            assert self.edges.setdefault(row.va,destination)==destination
        return super().step(row)

def machine(patch=None):
    cpu = Builder(img,patch)
    cpu.edges = {}
    cpu.real = {0x24c7360,0x23b9ba0,0x236bbf0,0x1cf11a0,0x26deb80,0x1c8e630,0x4f39d60,0x4fa4e60}
    for slot,addr in [(0x64df480,0x6355830),(0x64df4a0,0x635de30),(0x64e59b8,0x4f39d60)]:
        assert slots[slot]==addr
        cpu.memory.statics[slot]=addr
    for slot in (0x64df508,0x64df568):
        cpu.memory.statics[slot] = slot
    def alloc(c):
        size = c.regs[x.RDI]
        assert size in (192,288,1024)
        ptr = base+0x2000+0x400*len(c.blocks)
        c.blocks[ptr] = size
        c.regs[x.RAX] = ptr
    def release(c):
        c.freed.append((c.regs[x.RDI],c.regs[x.RSI]))
    def move(c):
        dst,src,n = [c.regs[r] for r in (x.RDI,x.RSI,x.RDX)]
        assert n<=1024
        c.memory.copy(dst,src,n)
        c.regs[x.RAX] = dst
    cpu.slots = {0x6355830:alloc,0x635de30:release,0x64df508:move,0x64df568:move}
    return cpu

def lookup(cpu,key):
    sp = x.STACK_TOP-0x400
    cpu.memory.write(sp+0x10,8,cpu.memory.read(base+16,8))
    cpu.regs = [x.POISON]*16
    cpu.regs[x.RSP] = sp
    cpu.regs[12:16] = [1<<63,cpu.memory.read(base,8),key,cpu.memory.read(base+8,8)]
    trace = []
    pc = 0x4205517
    for _ in range(500):
        if pc==0x42054f0:
            return [-1,*trace]
        if pc==0x4205607:
            return [cpu.xmm[1],*trace]
        assert 0x4205517<=pc<0x4205607
        if pc==0x420555a:
            addr = (cpu.regs[x.RAX]+8*cpu.regs[x.RDX]+16) % (1<<64)
            trace.append(cpu.memory.read(addr,8))
        if pc not in cpu.cache:
            cpu.cache[pc] = x.decode(cpu.read_code,pc)
        pc = cpu.step(cpu.cache[pc])
    raise AssertionError("unterminated tree lookup")

def put(c,k,bits):
    c.xmm[0] = bits
    assert c.run(entry,{x.RDI:base,x.RSI:k})==0

def seed(patch=None):
    c = machine(patch)
    c.blocks,c.freed = {},[]
    for i,v in enumerate((64,ring,31,64)):
        c.memory.write(base+8*i,8,v)
    for i in range(1,65):
        a = ring+16*((30+i)%64)
        c.memory.write(a,8,64*i)
        c.memory.write(a+8,8,0x7ff8000000000000+64*i)
    for i in range(65,113):
        put(c,64*i,0x7ff8000000000000+64*i)
    return c

lower = [0,12,24,36,48,59,66,73,80,87,94,101]

def split(edge,patch=None):
    c = seed(patch)
    m = c.memory.read
    root = m(base+8,8)
    assert m(base+16,8)==1 and m(root+186,2)==11
    assert [m(root+8+8*i,8) for i in range(11)]==[64*k for k in lower[1:]]
    for a,b in zip(lower,lower[1:]):
        for j in range(1,13-(b-a)):
            k = a*64+j
            put(c,k,0x7ff8000000000000+k)
    assert m(base+24,8)==143
    assert all(m(m(root+192+8*i,8)+186,2)==11 for i in range(12))
    put(c,lower[edge]*64+32,1<<63)
    return c

def audit(c):
    m = c.memory.read
    assert [m(base+i,8) for i in (0,16,24)]==[1<<63,2,144]
    seen = set()
    levels = [[],[],[]]
    def visit(ptr,h,parent,index):
        assert ptr not in seen and c.blocks[ptr]==(288 if h else 192)
        seen.add(ptr)
        assert m(ptr,8)==parent and (not parent or m(ptr+184,2)==index)
        n = m(ptr+186,2)
        assert (5<=n<=11 if parent else n==1)
        levels[h].append(n)
        if h:
            for i in range(n+1):
                visit(m(ptr+192+8*i,8),h-1,ptr,i)
    visit(m(base+8,8),2,0,None)
    assert sum(map(sum,levels))==144 and len(seen)==16
    assert seen==set(c.blocks)-{base+0x2000}
    assert c.freed==[(ring,1024),(base+0x2000,1024)]
    return levels

def check():
    data = Path("work/i3919/growth/out3").read_bytes()
    lines = iter(data.splitlines())
    hits = steps = 0
    for edge in range(12):
        c = split(edge)
        levels = audit(c)
        root = c.memory.read(base+8,8)
        print("edge",edge,"root",c.memory.read(root+8,8),"counts",levels)
        for q in [*(64*i+j for i in range(113) for j in (0,1,2,3,4,5,32,63)),2**64-1]:
            row = lookup(c,q)
            assert [edge,q,*row]==list(map(int,next(lines).split())),(edge,q,row)
            steps += len(row)-1
            hits += row[0]!=-1
    assert next(lines,None) is None and hits==144*12
    print("queries",len(data.splitlines()),"hits",hits,"comparisons",steps,sha256(data).hexdigest())
    for pc in sorted(c.seen):
        r = c.cache[pc]
        if r.op in ("call","calli"):
            print(hex(pc),c.read_code(pc,r.size).hex(),hex(c.edges.get(pc,r.target or 0)))
    for va,old,new in [(0x1c8ecc4,8,16),(0x1c8ed13,184,186),(0x1c8ed03,96,8)]:
        assert c.read_code(va,1)[0]==old
        bad = split(11,{va:new})
        try:
            audit(bad)
        except AssertionError:
            print("structural rejection",hex(va),old,new)
        else:
            q = c.memory.read(root+8,8)
            assert lookup(bad,q)!=lookup(c,q)
            print("lookup rejection",hex(va),old,new,q,lookup(bad,q))

if __name__=="__main__":
    check()
