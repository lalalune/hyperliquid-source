"""Endpoint update to temporary set destruction in both #115 callers."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "read-frontier"))
from probe import OWNER, slots, MAX, x, img, CH, STACK, fragment

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"elapsed-sampling"))
from gate import signed

def trace(keys, split, mode, threshold, date, second=False, changes=None):
    cpu = x.Machine(img, changes)
    m, r = cpu.memory, cpu.regs
    m.reset(0x22000)
    r[x.RSP] = STACK
    root, flag, buf = CH+0x1000, CH+0x2000, CH+0x3000
    m.write(flag, 1, mode)
    m.write(STACK+0x388, 8, flag)
    for i, v in enumerate((1<<63, root, int(bool(split)), len(keys))):
        m.write(STACK+0x280+8*i, 8, v)
    pointers = {}
    def node(addr, parent, edge, indices):
        assert 1 <= len(indices) <= 11
        m.write(addr, 8, parent)
        m.write(addr+0xb8, 2, edge)
        m.write(addr+0xba, 2, len(indices))
        for i, j in enumerate(indices):
            ptr = addr+8+i*8
            pointers[ptr] = keys[j]
            m.write(ptr, 8, keys[j])
            m.write(ptr+88, 8, 1000+j)
    if split:
        node(root, 0, 0, [split])
        for i, indices in enumerate((range(split), range(split+1, len(keys)))):
            child = root+0x200*(i+1)
            m.write(root+0xc0+i*8, 8, child)
            node(child, root, i, indices)
    else:
        if keys:
            node(root, 0, 0, range(len(keys)))
        else:
            m.write(STACK+0x280,8,0)
            m.write(STACK+0x288,8,8)

    live = {}
    def allocate(c):
        size = r[x.RDI]
        assert size in (32,104,200)
        addr = buf+len(live)*256
        assert addr not in live
        live[addr] = size
        r[x.RAX] = addr
    def reserve(c):
        hdr, n = r[x.RDI], r[x.RSI]
        assert m.read(hdr, 8) == n and m.read(hdr+8, 8) == buf
        assert (r[x.RDX], r[x.RCX], r[x.R8]) == (1, 8, 8)
        live[buf] = 16*n
        m.write(hdr, 8, 2*n)
    m.statics[0x64df480] = 0x64df480
    cpu.slots[0x64df480] = allocate
    cpu.calls = {0x5963a10: reserve, 0x231e050: reserve}
    cpu.real = {0x5346dd0, 0x5b89b80, 0x543ee50, 0x51347f0, 0x53f0d90,
                0x22c06b0, 0x294c650, 0x2388170, 0x26d2df0}
    start, build, _ = ((0x2be0b06, 0x243c5e0, 0x22c085a) if second else
                           (0x54b78d6, 0x51d1410, 0x5346e82))
    cpu.real.add(build)
    def free(c):
        assert live.pop(r[x.RDI]) == r[x.RSI]
    def move(c):
        dst, src, size = r[x.RDI], r[x.RSI], r[x.RDX]
        assert size <= 96
        m.copy(dst, src, size)
        r[x.RAX] = dst
    for slot, hook in [(0x64df4a0,free),(0x64df568,move),(0x64df508,move)]:
        m.statics[slot] = slot
        cpu.slots[slot] = hook
    cpu.real.update((0x4ca9df0,0x1cf0b40,0x5242f10,0x24722c0))
    first, stamp = (2024<<13|17,1,0), (date,2,0)
    m.write(STACK+24,8,OWNER)
    m.write(OWNER+0x4200,8,threshold)
    assert slots[0x64e0fc0]==0x162a290
    m.statics[0x64e0fc0]=0x162a290
    cpu.real.add(0x162a290)
    pc,offset,_,no=((0x2be0a45,0x4c8,0x2be0b06,0x2be0c3d) if second else
                      (0x54b7815,0x4b0,0x54b78d6,0x54b7a0d))
    for a,words in [(OWNER+0x4208,first),(STACK+offset,stamp)]:
        for i,v in enumerate(words):
            m.write(a+4*i,4,v)
    for _ in range(220):
        if pc == 0x162a41e:
            return [2]
        if pc == no:
            return [0]
        if pc == start:
            break
        if pc==0x162a39a:
            assert cpu.read_code(pc,3)==bytes.fromhex('48f7ea')
            product=signed(r[x.RAX],64)*signed(r[x.RDX],64)
            r[x.RAX],r[x.RDX]=product&MAX,(product>>64)&MAX
            pc+=3
        elif pc in (0x54b789d,0x2be0acd):
            assert cpu.read_code(pc,4)==bytes.fromhex('f20f2ac6')
            cpu.xmm[0]=x.to_bits(float(signed(r[x.RSI]&0xffffffff,32)))
            pc+=4
        else:
            pc=cpu.step(x.decode(cpu.read_code,pc))
    assert pc == start
    drop = 0x2be0c30 if second else 0x54b7a00
    fragment(cpu, start, (drop,), 18000)
    dst = STACK+(0x130 if second else 0x120)
    top, height, count = [m.read(dst+i,8) for i in (0,8,16)]
    out = []
    def walk(addr, h):
        assert h in (0,1) and addr in live
        n = m.read(addr+98,2)
        assert 1 <= n <= 11
        for i in range(n+1):
            if h:
                walk(m.read(addr+104+i*8,8), h-1)
            if i < n:
                ptr = m.read(addr+8+i*8,8)
                assert pointers[ptr] == m.read(ptr,8)
                out.append(pointers[ptr])
    if top:
        walk(top,height)
    assert count == len(out)
    fragment(cpu, drop, (no,), 5000)
    assert not live and all(m.read(p,8)==k for p,k in pointers.items())
    return [1,count,*out]

if __name__ == "__main__":
    for va in (0x54b66b0,0x2bdf8f0,0x162a290,0x51d1410,0x243c5e0,0x4ca9df0,0x1cf0b40,0x5242f10,0x24722c0):
        print("FDE", *map(hex, img.exact_fde(va)))
    for n in range(21):
        keys = sorted([125,135,0,1<<63,(1<<64)-1][:n]+list(range(1,n-4)))
        split = n//2 if n>11 else 0
        for mode in (0,2):
            for threshold in (x.to_bits(-1.),0, x.to_bits(1.)-1, x.to_bits(1.), x.to_bits(float("nan"))):
                date = 0 if threshold == x.to_bits(-1.) else 2024<<13|17
                args = keys,split,mode,threshold,date
                a = trace(*args)
                assert a == trace(*args,True)
                print(mode,split,threshold,date,n,*keys,"|",*a)
    for va, old, new, second in [(0x4ca9edc,8,16,False),(0x1cf0c2c,8,16,True),
                                  (0x2472539,200,201,True)]:
        assert img.blob[img.offset(va)] == old, hex(va)
        args = list(range(20)),10,0,0,2024<<13|17,second
        good = trace(*args)
        try:
            bad = trace(*args, changes={va:new})
        except (AssertionError,KeyError) as e:
            bad = type(e).__name__
        assert good != bad
        print("detected",hex(va),good,bad)
