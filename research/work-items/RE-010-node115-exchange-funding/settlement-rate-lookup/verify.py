from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
import bole_rate115 as elf
import x86_115 as x

img = elf.load_image(expected="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
w = Path("work/i3919/lookup")
bounds = dict(tuple(int(v,16) for v in line.split("pc=")[1].split(".."))
              for line in (w/"fde").read_text(encoding="utf-8").splitlines())
assert bounds[0x4551d60] == 0x4551e81 and bounds[0x4205370] > 0x4205607
cases = defaultdict(list)
for line in (w/"release.txt").read_text(encoding="utf-8").splitlines():
    n,k,v = map(int,line.split())
    cases[n].append((k,v))

base = x.HEAP_BASE
root = base+0x1000
sp = x.STACK_TOP-0x400
tag = 1<<63

def fixture(cpu,n,head):
    mem = cpu.memory
    mem.reset(0x20000)
    def put(addr,*words):
        for i,word in enumerate(words):
            mem.write(addr+8*i,8,word)

    def pair(i):
        key = 2*i+1
        rate = [0,tag,0x7ff8000000000000+key][i%5] if i%5<3 else elf.to_bits(i/128)
        return key,rate

    locations = {}
    if n<=64:
        cap = 64 if n else 0
        put(base,cap,root if n else 8,head,n)
        for i in range(n):
            addr = root+16*((i+head)%cap)
            key,value = pair(i)
            put(addr,key,value)
            locations[key] = addr+8
    else:
        levels = {65:[5,10],143:[11,11],1727:[11,11,11]}[n]
        put(base,tag,root,len(levels)-1,n)
        cursor = 0
        nodes = 0
        def build(depth):
            nonlocal nodes,cursor
            node = root+nodes*0x140
            nodes += 1
            count = levels[depth]
            mem.write(node+0xba,2,count)
            for j in range(count+1):
                if depth+1<len(levels):
                    put(node+0xc0+8*j,build(depth+1))
                if j<count:
                    key,value = pair(cursor)
                    cursor += 1
                    put(node+8+8*j,key)
                    locations[key] = node+0x60+8*j
                    put(locations[key],value)
            return node
        assert build(0)==root and cursor==n
    put(sp+0x120,base)
    for off,src in [(0x30,24),(0x10,16)]:
        put(sp+off,mem.read(base+src,8))
    return locations

def lookup(cpu,key):
    cpu.regs = [x.POISON]*16
    cpu.regs[x.RSP] = sp
    cpu.regs[12:16] = [tag,cpu.memory.read(base,8),key,cpu.memory.read(base+8,8)]
    pc = 0x4205517
    for _ in range(1000):
        if pc == 0x42054f0:
            return -1,None
        if pc == 0x4205607:
            return cpu.xmm[1],cpu.regs[x.RAX]
        assert 0x4205517<=pc<0x4205607 or 0x4551d60<=pc<0x4551e81
        if pc not in cpu.cache:
            cpu.cache[pc] = x.decode(cpu.read_code,pc)
        pc = cpu.step(cpu.cache[pc])
    raise AssertionError("lookup failed to terminate")

cpu = x.Machine(img)
cpu.real = {0x4551d60}
total = hits = 0
stream = sha256()
for n,queries in cases.items():
    heads = [0,1,31,63] if 0<n<=64 else [0]
    for head in heads:
        loc = fixture(cpu,n,head)
        for key,expected in queries:
            bits,addr = lookup(cpu,key)
            assert (bits,addr)==(expected,loc.get(key)), (n,head,key,bits,addr,expected)
            stream.update(f"{n} {head} {key} {bits} {addr}\n".encode())
            hits += addr is not None
            total += 1
    print(n,heads,len(queries)*len(heads),"queries")
print("queries",total,"hits",hits,"locations and bits",stream.hexdigest())
for va,old,new,n,head,key in [
    (0x42055f4,8,0,64,63,1), (0x42055e4,0x43,0x47,64,63,3),
    (0x42055ca,8,0x20,64,0,0), (0x42055a1,0xc0,0xc8,143,0,1),
    (0x4205543,0xa8,0xa0,143,0,23)]:
    assert cpu.read_code(va,1)[0]==old
    altered = x.Machine(img,{va:new})
    altered.real = cpu.real
    loc = fixture(altered,n,head)
    result = lookup(altered,key)
    assert result != (dict(cases[n])[key],loc.get(key))
    print("rejected",hex(va),n,head,key,result)

body = (w/"a/body").read_bytes()
assert len(body)==289
for site,dest,other in [(0x42055bd,0x4551d60,0x24c7360),(0x2dc1526,0x24c7360,0x4551d60)]:
    call = cpu.read_code(site,5)
    assert call == b'\xe8'+struct.pack("<i",dest-site-5)
    assert call != b'\xe8'+struct.pack("<i",other-site-5)
    target = cpu.read_code(dest,bounds[dest]-dest)
    print(hex(site),call.hex(),hex(dest),len(target),sha256(target).hexdigest())
    assert target==body
