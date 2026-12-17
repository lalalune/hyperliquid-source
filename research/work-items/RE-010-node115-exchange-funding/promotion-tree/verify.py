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
        if row.va==0x2dc168c:
            mem = self.memory
            root = mem.read(base+8,8)
            assert mem.read(base+24,8)==64 and mem.read(root+0xba,2)==5
            self.before = ([mem.read(root+8+8*i,8) for i in range(5)],
                           [mem.read(mem.read(root+0xc0+8*i,8)+0xba,2) for i in range(6)])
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

def promote(cpu,rank):
    mem = cpu.memory
    mem.reset(0x8000)
    cpu.before = None
    cpu.blocks = {}
    cpu.freed = []
    head = rank%64
    for i,v in enumerate((64,ring,head,64)):
        mem.write(base+i*8,8,v)
    for i in range(64):
        addr = ring+16*((head+i)%64)
        mem.write(addr,8,2*i+1)
        mem.write(addr+8,8,0x7ff8000000000001+2*i)
    cpu.xmm[0] = 1<<63
    assert cpu.run(entry,{x.RDI:base,x.RSI:2*rank})==0
    assert cpu.freed==[(ring,1024),(base+0x2000,1024)]
    tag,root,height,n = [mem.read(base+i*8,8) for i in range(4)]
    assert (tag,height,n)==(1<<63,1,65)
    count = mem.read(root+0xba,2)
    keys = [mem.read(root+8+i*8,8) for i in range(count)]
    children = [mem.read(root+0xc0+i*8,8) for i in range(count+1)]
    assert cpu.blocks[root]==288 and mem.read(root,8)==0
    assert len(set(children))==count+1
    for i,child in enumerate(children):
        assert cpu.blocks[child]==192 and mem.read(child,8)==root
        assert mem.read(child+0xb8,2)==i
    return keys,[mem.read(child+0xba,2) for child in children]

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

cpu = machine()
data = Path("work/i3919/tree/out3").read_bytes()
lines = iter(data.splitlines())
hits = steps = splits = 0
for rank in range(65):
    keys,lengths = promote(cpu,rank)
    assert cpu.before==([23,47,71,95,117],[11,11,11,11,10,5])
    print(rank,"root",*keys,"leaves",*lengths)
    assert sum(lengths)+len(keys)==65 and len(keys)==5+(rank<48)
    splits += len(keys)==6
    for query in [*range(129),2**64-1]:
        actual = lookup(cpu,query)
        assert [rank,query,*actual]==list(map(int,next(lines).split())),(rank,query,actual)
        hits += actual[0]!=-1
        steps += len(actual)-1
assert next(lines,None) is None and cpu.real<=cpu.seen
print("queries",len(data.splitlines()),"hits",hits,"comparisons",steps,"splits",splits,sha256(data).hexdigest())
for va,old,new,rank,key in [(0x1cf1802,5,4,64,127),(0x1cf18b7,0x60,8,64,117),
                            (0x1c8e70a,4,5,0,0),(0x42055a1,0xc0,0xc8,64,1)]:
    assert cpu.read_code(va,1)[0]==old
    altered = machine({va:new})
    promote(altered,rank)
    promote(cpu,rank)
    alt = lookup(altered,key)
    assert alt!=lookup(cpu,key)
    print("rejected",hex(va),old,new,rank,key,alt)
print("before insertion",cpu.before)
bounds = {}
for line in Path("work/i3919/tree/fde").read_text().splitlines():
    start,end = (int(v,16) for v in line.split("pc=")[1].split(".."))
    bounds[start] = end
    print("FDE",hex(start),end-start,sha256(cpu.read_code(start,end-start)).hexdigest())
assert set(bounds)==cpu.real|{entry,0x4205370}
assert bounds[0x4205370]>=0x4205607
for pc in sorted(cpu.seen):
    row = cpu.cache[pc]
    assert any(lo<=pc and row.next<=hi for lo,hi in bounds.items())
    if row.op in ("call","calli") or pc in (0x1cf17f9,0x1cf18b1,0x1c8e708,0x2dc168c):
        print(hex(pc),cpu.read_code(pc,row.size).hex(),row.op,hex(cpu.edges.get(pc,row.target or 0)))
