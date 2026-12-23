"""Interpret only the two empty-queue statistics paths on synthetic store images."""
import subprocess
import sys
from struct import pack, unpack

sys.path.insert(0, 'tools')
import x86_115 as x

TWINS = [(0x5afedf0, 0x4de2a50, 0x514e940), (0x5aff7c0, 0x4de15e0, 0x514ec40)]
FLAT, POP, CONVERT, NEXT = 0x57f1080, 0x57f2610, 0x5b739c0, 0x51df810
STATE = x.HEAP_BASE + 0x1000
STATS, REF, MEMBERS = STATE+0x180, STATE+0x400, STATE+0x500
NICHE = 1 << 63
CASES = [
    ('flat', 0, []), ('flat', 7, []), ('flat', 7, [1, 3, 4, 7, 9]),
    ('flat', 7, list(range(1, 8))), ('tree', 7, [2, 4, 6, 8]),
    ('tree', 7, []), ('tree', 35, [k for k in range(1,36) if k not in {2,12,23,29}]),
    ('tree', 35, [k for k in range(1,36) if k not in {2,12,23}]),
    ('tree', 35, list(range(1,36))),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def key(i):
    return b'A'*19 + bytes([i])


def row(i):
    return pack('<QQIIII', i, 2**64-1-i, 0xfd0017, i, i*31, 0)


def interpret(image, twin, case, patches=None):
    entry, retain, extract = twin
    form, n, active = case
    m = x.Machine(image, patches)
    mem = m.memory
    mem.reset()
    put, write, read = mem.put_bytes, mem.write, mem.read
    allocs, freed = [], []
    sizes = {}
    def alloc(cpu):
        size = cpu.regs[x.RDI]
        check(0 < size < 4096, 'allocation')
        addr = STATE+0x20000+len(allocs)*4096
        allocs.append(size)
        sizes[addr] = size
        cpu.regs[x.RAX] = addr

    def free(cpu):
        a, size = cpu.regs[x.RDI], cpu.regs[x.RSI]
        check(cpu.regs[x.RDX] == 0 and sizes.pop(a) == size, 'release')
        freed.append(size)

    def compare(cpu):
        size = cpu.regs[x.RDX]
        check(size == 20, 'key width')
        a, b = (mem.bytes_at(cpu.regs[r], size) for r in (x.RDI, x.RSI))
        cpu.regs[x.RAX] = ((a > b) - (a < b)) & 0xffffffff

    def copy(cpu):
        a,b,c = [cpu.regs[r] for r in (x.RDI,x.RSI,x.RDX)]
        put(a, mem.bytes_at(b,c))
        cpu.regs[x.RAX] = a

    for slot, addr, fn in [(0x64dfb50, x.MARK_BASE+1, compare), (0x64df568, x.MARK_BASE+2, copy),
                           (0x64df508, x.MARK_BASE+3, copy), (0x64df480, 0x6355830, alloc),
                           (0x64df4a0, 0x635de30, free)]:
        mem.statics[slot] = addr
        m.slots[addr] = fn
    m.real = {retain, extract, FLAT, POP, CONVERT, NEXT, 0x4d33d30, 0x4d22a10}
    # B-tree layouts for a set of 20-byte keys and a map with 32-byte payloads.
    def tree(root, items, values):
        base = root + 0x1000
        edge = 0x248 if values else 0xe8
        parent = edge-0xe8

        def node(ptr, keys, up, j):
            check(len(keys)<=11, 'node capacity')
            write(ptr+parent, 8, up)
            write(ptr+edge-4, 2, j)
            write(ptr+edge-2, 2, len(keys))
            for i,k in enumerate(keys):
                put(ptr+parent+8+i*20,key(k))
                if values:
                    put(ptr+i*32,row(k))
            if values:
                sizes[ptr] = edge + (96 if ptr==base and len(items)>11 else 0)

        if len(items) <= 11:
            if items:
                node(base, items, 0, 0)
            return (base if items else 0, 0, len(items))
        # Four leaves, with three intervening entries in the root.
        count, extra = divmod(len(items)-3, 4)
        check(5 <= count <= 10, 'leaf size')
        top, at = [], 0
        for j in range(4):
            ptr = base+(j+1)*0x1000
            stop = at + count + int(j<extra)
            node(ptr, items[at:stop], base, j)
            write(base+edge+8*j, 8, ptr)
            if j < 3:
                top.append(items[stop])
            at = stop+1
        node(base, top, 0, 0)
        return (base,1,len(items))

    put(STATE, bytes(0x200))
    write(STATE+0x68,8,8)
    write(REF,8,MEMBERS)
    put(MEMBERS, pack('<3Q', *tree(STATE+0x10000, active, False)))
    if form=='tree':
        put(STATS,pack('<4Q',NICHE,*tree(STATE+0x1000,list(range(1,n+1)),True)))
    else:
        ptr = STATE+0x2000
        put(STATS,pack('<4Q',9,ptr,7,n))
        for i in range(n):
            put(ptr+56*((7+i)%9),key(i+1)+bytes(4)+row(i+1))
    before = mem.bytes_at(STATE,0x200)
    m.run(entry, {x.RDI:STATE, x.RSI:STATE+0x700, x.RDX:REF, x.RCX:STATE+0x8000})
    after = mem.bytes_at(STATE,0x200)
    check(before[:0x180]+before[0x1a0:] == after[:0x180]+after[0x1a0:], 'adjacent state')
    check({retain, POP, 0x57f2810, extract if form=='tree' else FLAT} <= m.seen, 'missing path')
    cap, data, index, length = unpack('<4Q',mem.bytes_at(STATS,32))
    check(length<=n,'result size')
    output = ['tree' if cap == NICHE else 'flat']
    def record(addr, val):
        k = mem.bytes_at(addr,20)
        check(k==key(k[-1]),'address')
        fields = unpack('<QQIII',mem.bytes_at(val,28))
        output.append(f'{k[-1]}:'+'/'.join(map(str,fields)))
    def visit(ptr, height):
        count = read(ptr+0x246,2)
        check(height<=1 and count<=11 and ptr in sizes, 'live tree')
        for i in range(count+1):
            if height:
                visit(read(ptr+0x248+i*8,8),height-1)
            if i<count:
                record(ptr+0x168+i*20,ptr+i*32)
    if cap==NICHE:
        visit(data,index)
    else:
        check(cap>=length, 'capacity')
        for i in range(length):
            ptr = data+56*((index+i)%cap)
            record(ptr,ptr+24)
    check(len(output)==length+1,'length')
    if form=='tree':
        check((CONVERT in m.seen)==(cap!=NICHE), 'conversion')
        if cap!=NICHE:
            check(not sizes or sizes=={data:cap*56},'old tree released')
    return dict(result=' '.join(output), steps=m.steps, allocated=allocs, freed=freed,
                visited=sorted(hex(a) for a in m.real & m.seen))


def replay(image, rust):
    lines = [' '.join(map(str,[form,n,*active])) for form,n,active in CASES]
    answers = subprocess.check_output([rust],input='\n'.join(lines)+'\n',text=True).splitlines()
    check(len(answers)==2*len(CASES),'Rust output')
    records = []
    for j, case in enumerate(CASES):
        keep, inverse = answers[2*j:2*j+2]
        rec = dict(input=lines[j], rust_keep=keep, rust_inverse=inverse)
        for twin in TWINS:
            out = interpret(image,twin,case)
            check(out['result']==keep and (case[1]==0 or keep!=inverse),lines[j])
            rec[hex(twin[0])]=out
        records.append(rec)
    return records


def controls(image, clean):
    changed = []
    for twin in TWINS:
        for j, at, old, new in [(2, 0x57f12d7, 0x74, 0x75),
                                (4, twin[2]+0x127, 0x74, 0x75),
                                (7, twin[1]+0x23f, 32, 33)]:
            check(image.blob[image.offset(at)] == old, 'control opcode')
            mutant = interpret(image,twin,CASES[j],{at:new})
            original = clean[j]['rust_keep']
            check(mutant['result']!=original, 'uncaught instruction change')
            if j==7:
                check('flat'+original[4:]==mutant['result'],'only storage changes at 32')
            changed.append(dict(entry=hex(twin[0]),case=j,pc=hex(at),old=old,new=new,actual=mutant))
    return changed
