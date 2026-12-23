# SPDX-License-Identifier: MIT
import sys
from pathlib import Path
from hashlib import sha256
from struct import pack

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'compute-handoff'))
from compute import X, bounds, check, target

NEXT = 0x2390bf0
IT = X.HEAP_BASE+0x30000
ROOT = IT+4096


def seed(mem, height, width, fill=None):
    nodes = 0
    pairs = []

    def node(level, parent, edge):
        nonlocal nodes
        ptr = ROOT+4096*nodes
        nodes += 1
        count = width if level == height else 5+(nodes%7)
        mem.put_bytes(ptr,bytes(4096))
        mem.write(ptr,8,parent)
        mem.put_bytes(ptr+0x8cc,pack('<HH',edge,count))
        for i in range(count+1):
            if level:
                child = node(level-1,ptr,i)
                mem.write(ptr+0x8d0+8*i,8,child)
            if i<count:
                k,v = ptr+0x7f0+20*i,ptr+8+184*i
                rank = len(pairs)
                mem.put_bytes(k,rank.to_bytes(20,'big'))
                mem.write(v,8,rank*37+9)
                if fill:
                    fill(rank,v)
                pairs.append((k,v))
        return ptr

    node(height,0,0)
    return pairs


def walk(img,h,w,patch=None,trace=False):
    m = X.Machine(img,patch)
    mem = m.memory
    pairs = seed(mem,h,w)
    mem.put_bytes(IT,pack('<9Q',1,0,ROOT,h,0,0,0,0,len(pairs)))
    if trace:
        step = m.step
        visited = set()
        def log(ins):
            nxt = step(ins)
            if (ins.va,nxt) not in visited:
                print(hex(ins.va),m.read_code(ins.va,ins.size).hex(),ins.op,hex(nxt))
                visited.add((ins.va,nxt))
            return nxt
        m.step = log
    result = bytearray()
    for i,pair in enumerate(pairs):
        k = m.run(NEXT,{X.RDI:IT})
        v = m.regs[X.RDX]
        check((k,v),pair)
        check(mem.read(IT+64,8),len(pairs)-i-1)
        result.extend(mem.bytes_at(k,20)+mem.bytes_at(v,8))
    state = mem.bytes_at(IT,72)
    for _ in range(2):
        check(m.run(NEXT,{X.RDI:IT}),0)
        check(mem.bytes_at(IT,72),state)
    return bytes(result)


if __name__=='__main__':
    img = target()
    bounds(img,[(NEXT,0x2390e0f),(0x2382fa0,0x2383651)])
    for va in (0x2383006,0x2383385):
        raw = X.Machine(img).read_code(va,5)
        check(raw,b'\xe8'+pack('<i',NEXT-va-5))
        print('call',hex(va),raw.hex(),hex(NEXT))
    rust = Path(sys.argv[1]).read_bytes()
    for h,w in [(0,0),(0,1),(0,11),(1,1),(1,11),(2,2),(2,9)]:
        data = walk(img,h,w,trace=(h,w)==(2,2))
        check(data,rust[:len(data)])
        rust = rust[len(data):]
        print('tree',h,w,len(data)//28,sha256(data).hexdigest())
    check(rust,b'')
    for va,old,new in [(0x2390dc2,184,183),(0x2390dbb,0xf0,0xef),(0x2390d55,1,2),(0x2390d1d,0xd8,0xd0)]:
        check(X.Machine(img).read_code(va,1),bytes([old]))
        try:
            walk(img,1,1,{va:new})
        except ValueError as exc:
            print('rejected',hex(va),old,new,exc)
        else:
            raise AssertionError('mutation passed')
