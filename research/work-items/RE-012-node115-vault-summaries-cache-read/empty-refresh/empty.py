# SPDX-License-Identifier: MIT
import sys
from pathlib import Path
from struct import pack

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'compute-handoff'))
from compute import CACHE, COMPUTE, LOCK, STATE, TABLE, UPDATE, X, bounds, check, fragment, handoff, target

OLD = X.HEAP_BASE+0x10000
DROP = 0x23297e0


def trial(img,n,readers,patches=None,trace=False):
    def empty(m):
        mem = m.memory
        lock = STATE+0x6a8
        mem.write(lock,8,readers)
        mem.write(STATE+0x128,4,10**9)
        mem.write(STATE+0xb20,1,0)
        mem.write(STATE+0xb00,8,TABLE)
        mem.put_bytes(TABLE+0x1588,pack('<4Q',1<<63,0,0,0))
        m.real |= {0x2382fa0,0x2390bf0}
        fragment(m,COMPUTE,0x2a583b7)
        check(m.read_code(0x2a583b7,5),bytes.fromhex('f0480fc107'))
        check(m.regs[X.RDI],lock)
        old = mem.read(lock,8)
        check(old,readers+16)
        mem.write(lock,8,(old+m.regs[X.RAX])%(1<<64))
        m.regs[X.RAX] = old
        if trace:
            print('0x2a583b7 f0480fc107 local-xadd 0x2a583bc')
        fragment(m,0x2a583bc,0x29b1d9e)
        check(mem.read(lock,8),readers)

    m = handoff(img,(n,0,1),(0,8,0),patches,trace,empty)
    mem = m.memory
    old = pack('<3Q',n+7,OLD,n)
    check(mem.bytes_at(LOCK+8,24),old)
    mem.put_bytes(OLD,bytes(120*n))
    events = []
    for i in range(n):
        ptr = OLD+0x10000+i*64
        mem.put_bytes(OLD+120*i+32,pack('<3Q',9+i%7,ptr,3))
        events.append((ptr,9+i%7,0))
    events.append((OLD,(n+7)*120,0))
    seen = []

    def release(cpu):
        check(mem.read(LOCK,8),8)
        check(mem.bytes_at(LOCK+8,24),old)
        seen.append(tuple(cpu.regs[r] for r in (X.RDI,X.RSI,X.RDX)))
        check(seen[-1],events[len(seen)-1])

    m.slots[0x635de30] = release
    m.real |= {DROP}
    rsp = m.regs[X.RSP]
    fragment(m,UPDATE,DROP)
    check(m.regs[X.RDI],LOCK+8)
    fragment(m,DROP,0x2969615)
    check(m.regs[X.RSP],rsp+8)
    check(len(seen),n+1)
    check(mem.bytes_at(LOCK,32),pack('<4Q',0,0,8,0))
    length = mem.read(LOCK+24,8)
    # Re-enter the count read on the same cache, supplying live zero again.
    m.regs[X.R12] = 0
    fragment(m,0x2969470,0x2a42640)
    check(m.read_code(0x2a42640,9),bytes.fromhex('f0480fc183a8060000'))
    check(m.regs[X.RBX]+0x6a8,LOCK)
    check(mem.read(LOCK,8),16)
    check(m.regs[X.RAX],(1<<64)-16)
    mem.write(LOCK,8,0)
    m.regs[X.RAX] = 16
    if trace:
        print('0x2a42640 f0480fc183a8060000 local-xadd 0x2a42649')
    fragment(m,0x2a42649,0x29694b4)
    check(m.regs[X.RAX],length)
    pc = 0x29694b4
    for _ in range(2):
        pc = m.step(X.decode(m.read_code,pc))
    check(pc,0x2969615)
    return len(seen),length,int(pc==0x29694bd)


if __name__ == '__main__':
    img = target()
    bounds(img,[(COMPUTE,0x2a588ce),(0x2382fa0,0x2383651),(0x2390bf0,0x2390e0f),
                (UPDATE,0x2a5c7e0),(DROP,0x2329914)])
    rows = [tuple(map(int,s.split())) for s in Path(sys.argv[1]).read_text().splitlines()]
    check([r[0] for r in rows],[1,2,6,17,32,255])
    for n,changed,length,again in rows:
        for readers in (0,16,48):
            frees,actual,repeat = trial(img,n,readers,trace=n==2 and readers==0)
            check((changed,length,again),(int(frees>0),actual,repeat))
            print('replace',n,changed,length,again,readers,frees)
    for va,old,new in [(0x23830ac,8,16),(0x23830b4,0,1),(0x2329848,120,112),
                       (0x2a5c4a8,120,112),(0x2a5c4b9,16,8)]:
        check(X.Machine(img).read_code(va,1),bytes([old]))
        try:
            trial(img,2,0,{va:new})
        except ValueError as exc:
            print('rejected',hex(va),old,new,exc)
        else:
            raise AssertionError('mutation passed')
