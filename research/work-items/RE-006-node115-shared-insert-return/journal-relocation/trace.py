"""Journal growth evaluated from insert entry through normal return."""
from replay import (args, b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, total, vec)
from itertools import product

relative = {x: a for x, k, a, _ in image.relocations() if k == 8}
new = b.HEAP_BASE + 10*4096
data = bytearray()
flips = []
for twin, (slot, grow) in enumerate([(0x64e5a28,0x59630a0),(0x64e4f88,0x5962310)]):
    va = b.OWNERS[twin]['insert']
    assert relative[slot] == grow
    print("R_X86_64_RELATIVE", hex(slot), hex(grow))
    for ins in body(grow) + [x for x in body(va) if 0x16c <= x.address-va < 0x1a5]:
        print(hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str or '-')
    m = b.Machine(image)
    mem = setup(m)
    mem.statics[slot] = grow
    slab_slot = 0x64e5a30 + 8*twin
    slab_grow = relative[slab_slot]
    assert slab_grow == 0x43bbd40
    mem.statics[slab_slot] = slab_grow
    m.real = frozenset([grow, slab_grow])
    moved_rows = new + 12288

    def move_slab(cpu):
        out, cap, ptr, target, align, size = [cpu.regs[r] for r in
            (b.RDI, b.RSI, b.RDX, b.RCX, b.R8, b.R9)]
        assert (cap, ptr, target, align, size) == (2, rows, 4, 8, 272)
        assert mem.read(vec+8,8) == new and mem.read(vec+16,8) == n+1
        events.append('slab')
        mem.copy(moved_rows, rows, 544)
        put(mem,out,0,moved_rows)

    m.calls[0x43bd550] = move_slab

    def allocate(cpu):
        out, cap, ptr, target, align, size = [cpu.regs[r] for r in
            (b.RDI, b.RSI, b.RDX, b.RCX, b.R8, b.R9)]
        assert (cap, ptr, align) == (n, dst, 8)
        events.append(('move',target,size))
        if cap:
            mem.copy(new, ptr, cap*size)
        put(mem, out, 0, new)

    m.calls[0x5963650] = allocate
    cases = 0
    for full, n, carry, amount in product([False,True], [0,1,2,3,4,7], [(1,0),(1,1),(0,0),(1,mask)], [0,1,mask]):
        mem.reset(57344)
        events.clear()
        put(mem,stack,*carry)
        put(mem,hdr,2 if full else 4,rows,2,2,2)
        put(mem,rows,0,0,1,1)
        put(mem,rows+272,1,0,0,0)
        put(mem,rows+240,222)
        put(mem,rows+272+240,333)
        put(mem,level,1,0,1,1)
        put(mem,level+112,0,2)
        put(mem,total,0)
        put(mem,vec,n,dst,n)
        old = bytes((i*17+cases)%256 for i in range(8*712))
        mem.put_bytes(dst,old)
        mem.put_bytes(order,bytes((i*13+cases)%256 for i in range(272)))
        put(mem,order+224,amount)
        data += struct.pack('<5Q',twin,n,*carry,args[b.RDX])
        data += mem.bytes_at(order,272)+mem.bytes_at(rows,544)
        original = mem.bytes_at(rows,544)
        assert m.run(va,args) == 2
        assert events.count('slab') == int(full)
        if full:
            assert events.index('slab') > 1 and mem.bytes_at(rows,544) == original
            assert mem.read(hdr+8,8) == moved_rows and (moved_rows+544,272) in events
        _, cap, stride = events[0]
        assert events[0][0] == 'move' and events[1] == (new+n*stride,stride)
        assert mem.bytes_at(dst,len(old)) == old
        assert mem.read(vec+8,8) == new and mem.read(vec,8) == cap
        data += old[:n*stride]
        at = len(data)
        data += struct.pack('<5Q',stride,cap,mem.read(vec+16,8),events[1][0]-new,
                            mem.read(total,8))
        data += mem.bytes_at(new,n*stride+77)
        if (n,carry,amount) == (3,(1,1),1):
            flips += [at+i for i in (0,8,16,24,32,40,40+n*stride+16,40+n*stride+76)]
        cases += 1
    print('returns', cases, 'unique PCs', len(m.seen), 'stride', stride)
check(data,flips)
