# SPDX-License-Identifier: MIT
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'count-return'))
from count import INNER, X, bounds, check, clock, compare, elapsed, fixtures, fragment, start, target

OUTER, BOX, STATE, TABLE = (X.HEAP_BASE+i for i in (0xa000,0xb000,0xc000,0xe000))
RELOCS = {0x6442ed0:0x29ecf10, 0x6442ee8:0x297ec20,
          0x6442c20:0x29ec2e0, 0x6442c38:0x2979780,
          0x64df480:0x6355830, 0x64df4a0:0x635de30}


def poll(img, row, readers, patches=None, trace=False):
    m = start(img, patches)
    mem = m.memory
    rsp = m.regs[X.RSP]
    events = []

    def allocate(cpu):
        size = cpu.regs[X.RDI]
        events.append(('alloc', size))
        cpu.regs[X.RAX] = {48:OUTER, 32:BOX}[size]

    def release(cpu):
        addr, size, align = (cpu.regs[x] for x in (X.RDI,X.RSI,X.RDX))
        check(addr, {48:OUTER, 32:BOX}[size])
        check(align, 0)
        check(mem.read(addr+(41 if size == 48 else 24), 1), 1)
        events.append(('free', size))
        mem.put_bytes(addr, bytes([0xdd])*size)

    if trace:
        step = m.step
        def logged(ins):
            nxt = step(ins)
            if ins.va == 0x2a42649:
                print("0x2a42640 f0480fc183a8060000 local-xadd 0x2a42649")
            print(hex(ins.va), m.read_code(ins.va, ins.size).hex(), ins.op, hex(nxt))
            return nxt
        m.step = logged

    for slot, addr in RELOCS.items():
        check(img.relative()[slot], addr)
        mem.statics[slot] = addr
    m.real |= {0x297ec20,0x2979780,0x29ecf10,0x29ec2e0,0x29d7770}
    m.slots.update({0x6355830:allocate,0x635de30:release})
    m.calls.update({0x5c842e0:clock,0x5c84210:elapsed})
    mem.write(INNER,8,STATE-16)
    mem.write(STATE+0x150,1,0)
    mem.write(STATE+0xb20,1,0)
    mem.write(STATE+0x128,4,10**9)
    mem.write(STATE+0xb00,8,TABLE)
    mem.write(TABLE+0x15a0,8,row[1])
    mem.write(TABLE+0x1598,8,91)
    lock = STATE+0x6a8
    mem.write(lock,8,readers)
    fragment(m,0x2969382,0x2a366a0)
    check(m.regs[X.RDI], STATE)
    label = m.regs[X.RSI]
    check(mem.bytes_at(mem.read(label+8,8),mem.read(label+16,8)), b'num_vaults')
    fragment(m,0x2a366a0,0x2a3678b)
    check(mem.read(lock,8),readers+16)
    check(m.read_code(0x2a3678b,9),bytes.fromhex('f0480fc183a8060000'))
    if trace:
        print('0x2a3678b f0480fc183a8060000 local-xadd 0x2a36794')
    addr = m.regs[X.RBX]+0x6a8
    old = mem.read(addr,8)
    mem.write(addr,8,(old+m.regs[X.RAX])%(1<<64))
    m.regs[X.RAX] = old
    fragment(m,0x2a36794,0x2969470)
    check(mem.read(lock,8),readers)
    check(m.regs[X.RSP],rsp)
    check(m.regs[X.R12],row[1])
    check(events,[('alloc',48),('alloc',32),('free',32),('free',48)])
    return compare(m,*row,16)


if __name__ == '__main__':
    img = target()
    bounds(img,[(0x2969340,0x29698c1),(0x297ec20,0x297ed90),(0x2979780,0x29797f9),
                (0x29d7770,0x29d80e2),(0x2a366a0,0x2a36bb2),(0x29ecf10,0x29ecf99),
                (0x29ec2e0,0x29ec2e1),(0x29b8740,0x29b90b2),(0x2a42560,0x2a42a5c)])
    for slot in RELOCS:
        print('relative',hex(slot),hex(img.relative()[slot]))
    for row in fixtures():
        for readers in (0,32):
            print('branch',*row,readers,poll(img,row,readers,trace=row==(6,6,0) and readers==0))
    for va,old,new in [(0x2a36780,0xa0,0x98),(0x29797c8,0xc2,0xca),
                       (0x297ecf1,0xf2,0xea),(0x297ecec,1,0),(0x296942f,0xd4,0xcc)]:
        check(X.Machine(img).read_code(va,1),bytes([old]))
        try:
            poll(img,(6,6,0),0,{va:new})
        except ValueError as exc:
            print('rejected',hex(va),old,new,exc)
        else:
            raise AssertionError('mutation passed')
