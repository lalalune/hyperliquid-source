# SPDX-License-Identifier: MIT
import sys
from pathlib import Path
from struct import pack

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'live-count-poll'))
from live import BOX, OUTER, STATE, TABLE, RELOCS, X, bounds, check, compare, fixtures, fragment, start, target
from count import CACHE, FUTURE, INNER, LOCK

COMPUTE, UPDATE = 0x2a58040, 0x2a5c2e0
SLOTS = {0x64430f0:0x29ecf10, 0x6443108:0x297f560,
         0x6442ac0:0x29ec2e0, 0x6442ad8:0x2979c10}


def handoff(img, row, header, patches=None, trace=False, payload=None):
    m = start(img, patches)
    mem = m.memory
    rsp = m.regs[X.RSP]
    mem.write(INNER,8,STATE-16)
    mem.write(STATE+0x150,1,0)
    m.regs[X.R12] = row[1]
    pc = int(compare(m,*row,0),16)
    if not row[2]:
        return 'skip'
    events = []

    def alloc(cpu):
        size = cpu.regs[X.RDI]
        events.append(size)
        cpu.regs[X.RAX] = {48:OUTER,32:BOX}[size]

    def free(cpu):
        addr,size,align = (cpu.regs[i] for i in (X.RDI,X.RSI,X.RDX))
        check(addr,{48:OUTER,32:BOX}[size])
        check(align,0)
        check(mem.read(addr+(41 if size==48 else 24),1),1)
        mem.put_bytes(addr,b'\xdd'*size)
        events.append(-size)

    def label(addr,name):
        check(mem.read(addr,8),0)
        check(mem.bytes_at(mem.read(addr+8,8),mem.read(addr+16,8)),name)

    def supply(cpu):
        mem.put_bytes(cpu.regs[X.RDI],pack('<3Q',*header))
        cpu.regs[X.RAX] = cpu.regs[X.RDI]

    if trace:
        step = m.step
        def logged(ins):
            nxt = step(ins)
            print(hex(ins.va),m.read_code(ins.va,ins.size).hex(),ins.op,hex(nxt))
            return nxt
        m.step = logged

    for slot,addr in (RELOCS|SLOTS).items():
        check(img.relative()[slot],addr)
        mem.statics[slot] = addr
    m.real |= set(SLOTS.values()) | {0x29b1d20,0x29d5ae0,COMPUTE}
    m.slots.update({0x6355830:alloc,0x635de30:free})
    fragment(m,pc,COMPUTE)
    check(m.regs[X.RSI],STATE)
    label(m.regs[X.RDX],b'compute_small_vault_summaries')
    if payload:
        payload(m)
    else:
        m.stub(supply)
        check(m.pop(),0x29b1d9e)
    fragment(m,0x29b1d9e,UPDATE)
    check(events,[48,32,-32,-48])
    check(mem.read(FUTURE+0x58,1),1)
    check(m.regs[X.RSP],rsp-8)
    check(mem.read(rsp-8,8),0x2969615)
    check(m.regs[X.RDI],rsp)
    check(mem.bytes_at(rsp,32),pack('<4Q',*header,CACHE))
    label(mem.read(rsp+32,8),b'small_vault_summaries_update')
    return m


if __name__ == '__main__':
    img = target()
    bounds(img,[(0x2969340,0x29698c1),(0x297f560,0x297f70d),(0x2979c10,0x2979ca6),
                (0x29b1d20,0x29b26ed),(0x29d5ae0,0x29d6484),(COMPUTE,0x2a588ce),
                (UPDATE,0x2a5c7e0),(0x29ecf10,0x29ecf99),(0x29ec2e0,0x29ec2e1)])
    for slot in SLOTS:
        print('relative',hex(slot),hex(img.relative()[slot]))
    for row in fixtures():
        for vec in [(0,8,0),(13,TABLE,5),(0x100000003,TABLE+512,0x100000001)]:
            result = handoff(img,row,vec,trace=row==(6,5,1) and vec[0]==13)
            print(*row,*vec,'skip' if result=='skip' else 'update')
    for va,old,new in [(0x2979c65,24,16),(0x297f601,48,40),(0x297f663,1,0),
                       (0x29695b7,72,64),(0x29695fe,24,16)]:
        check(X.Machine(img).read_code(va,1),bytes([old]))
        try:
            handoff(img,(6,5,1),(13,TABLE,5),{va:new})
        except ValueError as exc:
            print('rejected',hex(va),old,new,exc)
        else:
            raise AssertionError('mutation passed')
