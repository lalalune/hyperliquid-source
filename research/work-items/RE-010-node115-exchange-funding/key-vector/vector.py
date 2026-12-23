"""Reach the shared predicate over split 16-byte rows, preserving pointer identity."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'read-frontier'))
from probe import x, img, slots, STACK, fragment

base = x.HEAP_BASE
out, flag, buf = base+128, base+256, base+0x10000
malloc, error = slots[0x64df480], slots[0x64df498]
assert (malloc,error) == (0x6355830,0x141e264)


def prepare(keys, split, mode, changes=None):
    cpu = x.Machine(img,changes)
    m,r = cpu.memory,cpu.regs
    m.reset()
    r[x.RDI],r[x.RSI],r[x.RSP] = out,base,STACK-8
    m.write(STACK-8,8,1)
    a,b = base+0x6000,base+0x1000
    for i,v in enumerate([2,a,a+16*split,b,b+16*(len(keys)-split),0,0,0,0,flag]):
        m.write(base+8*i,8,v)
    m.write(flag,1,mode)
    keep = []
    for i,k in enumerate(keys):
        ptr = a+16*i if i<split else b+16*(i-split)
        m.write(ptr,8,k)
        m.write(ptr+8,8,999-i)
        if mode!=2 or k not in (125,135):
            keep.append(ptr)
    def grow(c):
        hdr,n = r[x.RDI],r[x.RSI]
        assert m.read(hdr,8)==n and m.read(hdr+8,8)==buf
        assert (r[x.RDX],r[x.RCX],r[x.R8])==(1,8,8)
        m.write(hdr,8,2*n)
    cpu.calls[0x5963a10] = grow
    cpu.real = {0x543ee50,error}
    for slot in [0x64df480,0x64df498]:
        m.statics[slot] = slots[slot]
    return cpu,keep


def check(va,keys,split,mode,fail):
    c,keep = prepare(keys,split,mode)
    alloc = []
    def request(cpu):
        alloc.append(cpu.regs[x.RDI])
        cpu.regs[x.RAX] = 0 if fail else buf
    c.slots[malloc] = request
    stop = fragment(c,va,(1,error),5000)
    assert alloc == ([32] if keep else [])
    if fail and keep:
        assert stop==error and (c.regs[x.RDI],c.regs[x.RSI])==(8,32)
        return 'error(8,32)'
    assert stop==1
    cap,ptr,n = [c.memory.read(out+i,8) for i in (0,8,16)]
    assert n==len(keep) and cap==(max(4,1<<(n-1).bit_length()) if n else 0)
    assert ptr==(buf if keep else 8)
    assert keep==[c.memory.read(ptr+8*i,8) for i in range(n)]
    return cap,n


if __name__=='__main__':
    for va in (0x5b89b80,0x5b6fa00):
        for keys in ([],[125,135],[125,7,135,7,2,3,4,5,6,8,9]):
            for mode in (0,2):
                for fail in (False,True):
                    results=[check(va,keys,s,mode,fail) for s in range(len(keys)+1)]
                    assert len(set(results))==1
                    print(hex(va),keys,mode,fail,len(results),results[0])
