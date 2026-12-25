"""Static #115 timeout error ownership and peer result."""
from pathlib import Path
from itertools import product
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-connector-expiry'))
from expiry import X, CONFIG, DIAL, expire, start, require, advance, native, compare

BOX = CONFIG+0x800
DROP = 0x4ecddc0
SLOTS = (0x64df6e8, 0x64df480, 0x64df4a0, 0x64e00b8, 0x649e478,
         0x64e0990, 0x64e0ae8, 0x64dfc28, 0x64e14e8, 0x64e0178)


def timeout(m, seen, rel, state, rc, cap, length, meta, fail):
    mem, r = m.memory, m.regs
    mem.statics[0x64e0178] = rel[0x64e0178]
    require(expire(m, set(), state, rc, 0, 37, 0, 0, 0)[0]=='0x5a67157', 'expiry')
    sp = r[X.RSP]
    dest = mem.read(sp+0x298, 8)
    require(r[X.RDI]==0x4326d0 and r[X.RSI]==sp+0x370, 'format')
    require([mem.read(sp+i,8) for i in range(0x370,0x390,8)] ==
            [DIAL+0xa00,0x5616320,sp+0x47,rel[0x64e0178]], 'format arguments')
    events = []
    ptr = BOX+128 if cap else 1
    mem.put_bytes(BOX, bytes([0xdd])*80)
    def render(vm):
        require(r[X.RSI]==0x4326d0 and r[X.RDX]==sp+0x370, 'descriptor')
        for i,v in enumerate((cap,ptr,length)):
            mem.write(r[X.RDI]+8*i,8,v)
        r[X.RAX] = r[X.RDI]

    def allocate(vm):
        events.append('alloc'+str(r[X.RDI]))
        r[X.RAX] = 0 if fail else BOX

    def release(vm):
        require(r[X.RDI] in (BOX,ptr) and r[X.RDX]==0, 'release')
        events.append(('box' if r[X.RDI]==BOX else 'text')+str(r[X.RSI]))

    def log(vm):
        arg = sp+0xfa0
        require(r[X.RDI]==0x43460d and r[X.RSI]==sp+0x1480, 'outer')
        require([mem.read(sp+i,8) for i in (0x1a68,0x1a70,0x14a0,0x14a8)] ==
                [0x4369e3,arg,sp+0x1a68,0x582a220], 'nested')
        require([mem.read(arg+i,8) for i in range(0,32,8)] ==
                [DIAL+20,rel[0x64e14e8],sp+0x968,rel[0x64dfc28]], 'args')
        require(mem.read(sp+0x968,8)==BOX, 'owner')
        events.append('log')

    for slot,hook in ((0x64df6e8,render),(0x64df480,allocate),(0x64df4a0,release),
                      (0x64e00b8,lambda vm: mem.put_bytes(r[X.RDI],bytes([meta])*48)),
                      (0x64e0990,lambda vm: mem.put_bytes(r[X.RDI],bytes(12))),
                      (0x64e0ae8,log)):
        mem.statics[slot] = rel[slot]
        m.slots[rel[slot]] = hook
    mem.statics.update({i:rel[i] for i in SLOTS})
    mem.statics.update({0x64f01a8:0,0x64f0198:0})
    m.real |= {0x5aa9050,0x4ece230,0x4ece2a0,DROP}
    m.real = m.real.difference(rel[s] for s in SLOTS if s!=0x649e478)
    pc = advance(m,0x5a67157,{0x4ece326,0x5a67456},seen)
    if pc==0x4ece326:
        seen.add(pc)
        return ['/'.join(events),r[X.RDI],r[X.RSI]]
    require(mem.bytes_at(BOX+8,48)==bytes([meta])*48 and mem.read(BOX+64,8)==ptr,'layout')
    advance(m,pc,{0x5a69529},seen)
    return ['/'.join(events),hex(mem.read(BOX,8)),mem.read(BOX+56,8),mem.read(BOX+72,8),
            mem.read(dest,8),mem.read(dest+8,1),*(mem.read(DIAL+i,1) for i in
            (0xf91,0xf92,0xf98,0x1d))]


if __name__=='__main__':
    image,m = start()
    rel = image.relative()
    saved = (m.real,m.slots.copy(),m.memory.statics.copy())
    initial,seen,rows = m.regs[:],set(),[]
    for state,rc,pair,meta,fail in product((0,1),(-1,0),((0,0),(1,1),(64,37),(128,64)),(0,1),(0,1)):
        m.regs[:] = initial
        m.real,m.slots,m.memory.statics = saved[0],saved[1].copy(),saved[2].copy()
        case = (state,rc,*pair,meta,fail)
        out = timeout(m,seen,rel,*case)
        print(*case,*out)
        rows.append((case,' '.join(map(str,out))))
    for slot in SLOTS:
        print(hex(slot),hex(rel[slot]),file=sys.stderr)
    for va,n in ((0x4326d0,19),(0x4369e3,34)):
        a = image.offset(va)
        print(hex(va),image.blob[a:a+n].hex(),file=sys.stderr)
    native(image,{image.fde(a)[0] for a in seen},seen)
    compare(sys.argv[1],rows)
