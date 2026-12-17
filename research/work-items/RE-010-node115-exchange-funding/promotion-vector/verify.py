from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0, "tools")
import bole_rate115 as elf
import x86_115 as x

img = elf.load_image(expected="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
base = x.HEAP_BASE
src, dst, out = base+0x1000, base+0x2000, base+64
entry = 0x236bbf0
slots = img.relative()

def machine(patch=None):
    cpu = x.Machine(img,patch)
    for slot,addr in [(0x64df480,0x6355830),(0x64df4a0,0x635de30)]:
        assert slots[slot]==addr
        cpu.memory.statics[slot]=addr
    return cpu

def collect(cpu,cap,head,n):
    mem = cpu.memory
    mem.reset(0x3000)
    events = []
    def alloc(c):
        events.append(("alloc", c.regs[x.RDI]))
        c.regs[x.RAX] = dst
    def release(c):
        events.append(("release", c.regs[x.RDI], c.regs[x.RSI], c.regs[x.RDX]))
    cpu.slots = {0x6355830:alloc,0x635de30:release}
    for j,v in enumerate((cap,src if cap else 8,head,n)):
        mem.write(base+j*8,8,v)
    for i in range(n):
        key = 2*i+1
        addr = src+16*((head+i)%cap)
        mem.write(addr,8,key)
        mem.write(addr+8,8,[0,1<<63,0x7ff8000000000000|key,elf.to_bits(i/128)][i%4])
    assert cpu.run(entry,{x.RDI:out,x.RSI:base})==out
    assert events == ([("alloc",16*n)] if n else []) + ([("release",src,16*cap,0)] if cap else [])
    assert mem.read(out+8,8)==(dst if n else 8) and mem.read(out+16,8)==n
    assert mem.read(dst+16*n,1)==x.STACK_MARK
    return [mem.read(out,8)]+[mem.read(dst+i*8,8) for i in range(n*2)]

cpu = machine()
for site,target in [(0x2dc157b,0x23b9ba0),(0x23b9bc9,entry)]:
    assert x.decode(cpu.read_code,site).target==target
    print(hex(site),cpu.read_code(site,5).hex(),hex(target))
body = cpu.read_code(entry,545)
print("target",len(body),sha256(body).hexdigest())
count = rows = split = 0
stream = sha256()
for line in Path("work/i3919/vector/release.txt").open():
    cap,head,n,*expected = map(int,line.split())
    actual = collect(cpu,cap,head,n)
    assert actual==expected,(cap,head,n)
    stream.update(line.encode())
    count += 1
    rows += n
    split += head+n>cap
print("cases",count,"split",split,"pairs",rows,"stream",stream.hexdigest())
for va,old,new in [(0x236bcca,8,0),(0x236bd07,8,0),(0x236bd92,24,16)]:
    assert cpu.read_code(va,1)[0]==old
    assert collect(machine({va:new}),64,63,64)!=collect(cpu,64,63,64)
    print("rejected",hex(va),old,new)
