"""Admitted nonempty tree header to the sorted key builder in both #115 callers."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "read-frontier"))
from probe import x, img, CH, STACK, fragment

def trace(keys, split, mode, second=False, changes=None):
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
        node(root, 0, 0, range(len(keys)))

    def allocate(c):
        assert r[x.RDI] == 32
        r[x.RAX] = buf
    def reserve(c):
        hdr, n = r[x.RDI], r[x.RSI]
        assert m.read(hdr, 8) == n and m.read(hdr+8, 8) == buf
        assert (r[x.RDX], r[x.RCX], r[x.R8]) == (1, 8, 8)
        m.write(hdr, 8, 2*n)
    m.statics[0x64df480] = 0x64df480
    cpu.slots[0x64df480] = allocate
    cpu.calls = {0x5963a10: reserve, 0x231e050: reserve}
    cpu.real = {0x5346dd0, 0x5b89b80, 0x543ee50, 0x51347f0, 0x53f0d90,
                0x22c06b0, 0x294c650, 0x2388170, 0x26d2df0}
    start, build, empty = ((0x2be0b06, 0x243c5e0, 0x22c085a) if second else
                           (0x54b78d6, 0x51d1410, 0x5346e82))
    cpu.real.add(build)
    if fragment(cpu, start, (build, empty), 8000) == empty:
        dst = STACK+(0x130 if second else 0x120)
        assert m.read(dst, 8) == m.read(dst+16, 8) == 0
        return []
    desc = r[x.RSI]
    assert m.read(desc, 8) == m.read(desc+8, 8) == buf
    end = m.read(desc+24, 8)
    assert buf < end <= buf+8*len(keys) and (end-buf)%8 == 0
    out = []
    for addr in range(buf, end, 8):
        ptr = m.read(addr, 8)
        assert pointers[ptr] == m.read(ptr, 8)
        out.append(pointers[ptr])
    return out

if __name__ == "__main__":
    for va in (0x54b66b0,0x2bdf8f0,0x5346dd0,0x5b89b80,0x543ee50,0x51347f0,
               0x53f0d90,0x22c06b0,0x294c650,0x2388170,0x26d2df0,0x51d1410,0x243c5e0):
        print("FDE", *map(hex, img.exact_fde(va)))
    for n in (1,2,3,4,5,8,11,12,13,16,17,20):
        for split in ([0] if n<=11 else range(max(5,n-12),min(12,n-5))):
            for k in range(n):
                keys = sorted([125,135,0,1<<63,(1<<64)-1][:n]+list(range(1,n-4)))
                if k:
                    keys = [125-k+i if i<=k else 134+i-k for i in range(n)]
                for mode in (0,2,255):
                    a = trace(keys,split,mode)
                    assert a == trace(keys,split,mode,True)
                    print(mode,split,n,*keys,"|",len(a),*a)
    for va, old, new, second in [(0x543ef5a,135,134,False),(0x294c763,125,124,True),
                                  (0x51349b8,8,0x60,False)]:
        assert img.blob[img.offset(va)] == old
        args = sorted([125,135]+list(range(10))), 5, 2, second
        good = trace(*args)
        try:
            bad = trace(*args, changes={va:new})
        except KeyError as e:
            bad = ("non-key pointer", hex(e.args[0]))
        assert good != bad
        print("detected",hex(va),good,bad)
