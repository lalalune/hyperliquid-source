# SPDX-License-Identifier: MIT
import sys
from pathlib import Path
from struct import pack, unpack
from hashlib import sha256

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'populated-tree'))
from tree import ROOT, NEXT, seed
from compute import X, COMPUTE, CACHE, LOCK, STATE, TABLE, UPDATE, FUTURE, handoff, bounds, check, fragment, target
from ready import WRAPPER, PAYLOAD, PATHS, e
from compare import Reader

VEC = e.H+0x20000
OLD = e.H+0x10000


def trial(img,h,w,leader,cutoff,patch=None,trace=False):
    reader = Reader(img)
    reader.arena = e.H+0x100000
    n = len(seed(reader.m.memory,h,w))
    cap = max(4,n)
    calls = []
    visited = set()

    def compute(m):
        mem = m.memory
        if trace:
            step = m.step
            def log(ins):
                nxt = step(ins)
                if (ins.va,nxt) not in visited:
                    print(hex(ins.va),m.read_code(ins.va,ins.size).hex(),ins.op,hex(nxt))
                    visited.add((ins.va,nxt))
                return nxt
            m.step = log
        def fill(i,v):
            name = e.NAMES+4*i
            mem.put_bytes(name,f'v{i:03}'.encode())
            mem.put_bytes(v,pack('<7Q',0,0,0,0,4,name,4))
            mem.put_bytes(v+128,pack('<III20s20sB',e.date_word(1970,1),0,i*1000000+999999,
                                      bytes([i])*20,bytes([i%2])*20,i%2))
        pairs = seed(mem,h,w,fill)
        mem.write(STATE+0x6a8,8,0)
        mem.write(STATE+0x128,4,10**9)
        mem.write(STATE+0xb20,1,0)
        mem.write(STATE+0xb00,8,TABLE)
        mem.put_bytes(TABLE+0x1588,pack('<4Q',1<<63,ROOT,h,n))
        mem.put_bytes(TABLE+0x1338,pack('<2Q',91,1))
        def equity(cpu):
            i = len(calls)
            check(cpu.regs[X.RDI],pairs[i][1])
            check(mem.bytes_at(cpu.regs[X.RSI],24),pack('<3Q',91,TABLE+128,TABLE+0x670))
            calls.append(i)
            cpu.regs[X.RAX] = ((i-3)*1000001)%(1<<64)
        def alloc(cpu):
            if cpu.regs[X.RDI]==120*cap:
                check(len(calls),1)
                cpu.regs[X.RAX] = VEC
            else:
                check(cpu.regs[X.RDI],4)
                reader._alloc(cpu)
        def context(cpu):
            check(mem.read(cpu.regs[X.RDI],2),0x156)
        check(img.relative()[0x64e5098],e.BUILDER)
        check(img.relative()[e.SLOT_EQUITY],e.EQUITY)
        mem.statics.update(reader.m.memory.statics)
        mem.statics[0x64e5098] = e.BUILDER
        m.slots.update(reader.m.slots)
        m.slots.update({e.ALLOC:alloc,e.EQUITY:equity})
        m.calls[0x44e0810] = context
        m.real |= {0x2382fa0,NEXT,e.BUILDER}
        fragment(m,COMPUTE,0x2a583b7)
        check(calls,list(range(n)))
        check(m.read_code(0x2a583b7,5),bytes.fromhex('f0480fc107'))
        check(m.regs[X.RDI],STATE+0x6a8)
        check(mem.read(STATE+0x6a8,8),16)
        check(m.regs[X.RAX],2**64-16)
        mem.write(STATE+0x6a8,8,0)
        m.regs[X.RAX] = 16
        fragment(m,0x2a583bc,0x29b1d9e)

    m = handoff(img,(0,n,1),(cap,VEC,n),patch,payload=compute)
    mem = m.memory
    releases = []
    def free(cpu):
        check(mem.read(LOCK,8),8)
        releases.append((cpu.regs[X.RDI],cpu.regs[X.RSI]))
    m.slots[0x635de30] = free
    m.real |= {0x23297e0}
    fragment(m,UPDATE,0x2969615)
    check(releases,[(OLD,840)])
    check(mem.bytes_at(LOCK,32),pack('<4Q',0,cap,VEC,n))
    def fields(ptr,count):
        items = []
        for i in range(count):
            r = ptr+120*i
            check(mem.read(r,8),0)
            name = mem.bytes_at(mem.read(r+40,8),mem.read(r+48,8)).decode()
            items.append(f'{name}:{mem.read(r+64,8)}:{mem.read(r+56,8):016x}:{mem.read(r+112,1)}:'
                         +mem.bytes_at(r+72,40).hex())
        return ' '.join(items)
    cache = fields(VEC,n)
    rsp = m.regs[X.RSP]
    m.real |= reader.m.real | {WRAPPER,PAYLOAD,e.COLLECT}
    m.slots[e.ALLOC] = reader._alloc
    mem.put_bytes(FUTURE+0x26,bytes([int(leader>=0)])+bytes([max(0,leader)])*20)
    mem.write(CACHE+0x118,8,0)
    fragment(m,0x2969615,0x2969618)
    mem.put_bytes(rsp,pack('<III',e.date_word(1970,1),7200,cutoff*10**6))
    fragment(m,0x296961e,PAYLOAD)
    fragment(m,PAYLOAD,0x2a4a5a6)
    start,call,stop = PATHS[1]
    fragment(m,start,call)
    check(mem.bytes_at(m.regs[X.RSI],32),pack('<4Q',VEC,VEC+120*n,FUTURE+0x26,rsp+0x58))
    fragment(m,call,stop)
    fragment(m,0x2a4a8a4,0x2969743)
    _,ptr,count = unpack('<3Q',mem.bytes_at(rsp+0x60,24))
    check(fields(VEC,n),cache)
    return (f'{n} {cache} | {count} '+fields(ptr,count)).rstrip()


if __name__=='__main__':
    img = target()
    bounds(img,[(COMPUTE,0x2a588ce),(0x2382fa0,0x2383651),(NEXT,0x2390e0f),
                (e.BUILDER,e.BUILDER+582),(UPDATE,0x2a5c7e0),(WRAPPER,0x29bbfe8),
                (0x2969340,0x29698c1),(e.GROW,e.GROW+142),(0x231dc90,0x231dc90+233)])
    print('relative',hex(0x64e5098),hex(img.relative()[0x64e5098]))
    rows = Path(sys.argv[1]).read_text().splitlines()
    check(len(rows),72)
    for n in (1,3,4,5,11,16):
        h,w = (1,1) if n==16 else (0,n)
        for cutoff in (0,max(1,n-1),n if n>1 else 2):
            for leader in (-1,0,1,2):
                expected = rows.pop(0)
                row = trial(img,h,w,leader,cutoff,trace=n==16 and cutoff==0 and leader==-1)
                check(row,expected)
                print('case',n,max(4,n),cutoff,leader,row.split('| ')[1].split()[0],sha256(row.encode()).hexdigest())
    for va,old,new in [(0x238314a,4,3),(0x2383165,120,119),(0x23833ea,0xa8,0xa0),
                       (0x2a5c4b9,16,8),(0x2a4a9a5,120,119)]:
        check(X.Machine(img).read_code(va,1),bytes([old]))
        try:
            trial(img,0,3,-1,0,{va:new})
        except ValueError as exc:
            print('rejected',hex(va),old,new,exc)
        else:
            raise AssertionError('mutation passed')
