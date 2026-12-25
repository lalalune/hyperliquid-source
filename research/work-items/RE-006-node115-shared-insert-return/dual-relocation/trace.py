"""Static full insert with two disjoint allocation replies."""
from replay import (args, b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, total, vec)
from itertools import product


fresh = b.HEAP_BASE + 16*4096

relative = {x: a for x, k, a, _ in image.relocations() if k == 8}
new = b.HEAP_BASE + 10*4096
data = bytearray()
flips = []
error = relative[0x64df498]
print('common slot 0x64df498', hex(error))
for twin, slot in enumerate([0x64e5a28, 0x64e4f88]):
    va = b.OWNERS[twin]['insert']
    slab = 0x64e5a30 + 8*twin
    m = b.Machine(image)
    mem = setup(m)
    for address in [slot, slab, 0x64df498, 0x64df480, 0x64df588]:
        mem.statics[address] = relative[address]
        print('R_X86_64_RELATIVE', hex(address), hex(relative[address]))
    m.real = frozenset([relative[slot], relative[slab], 0x5963650, 0x43bd550])
    for start in [b.OWNERS[twin]['owner'], va, relative[slot], relative[slab], 0x5963650, 0x43bd550]:
        for i in body(start):
            if start == va and not 0 <= i.address-va < 0x42b:
                continue
            if start == b.OWNERS[twin]['owner'] and (i.mnemonic, i.op_str) != ('call', hex(va)):
                continue
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')


    def allocate(cpu, resize):
        slab_move = len(moves) == 1
        length, width, src, target = ((n,272,rows,fresh) if slab_move
                                      else (j,stride,dst,new))
        assert resize == bool(length)
        amount = cpu.regs[b.RSI if resize else b.RDI]
        assert amount == max(4,2*length)*width
        if slab_move:
            assert mem.read(vec+8,8) == new and mem.read(vec+16,8) == j+1
            assert (new+j*stride,stride) in events
        if resize:
            assert cpu.regs[b.RDI] == src
            mem.copy(target,src,length*width)
        cpu.regs[b.RAX] = target
        moves.append(target)

    m.slots[relative[0x64df480]] = lambda cpu: allocate(cpu, False)
    m.slots[relative[0x64df588]] = lambda cpu: allocate(cpu, True)
    stride = 696+16*twin
    cases = 0
    for j, n, carry, amount, count in product([0,1,3,7],range(5),
            [(1,0),(1,1),(1,2),(1,mask),(0,1)], [1,mask], [0,mask]):
        mem.reset(73728)
        events.clear()
        put(mem,stack,*carry)
        put(mem,hdr,n,rows,n,count,n)
        put(mem,vec,j,dst,j)
        put(mem,total,mask-count)
        put(mem,level,int(n>0),0,int(n>0),max(0,n-1))
        put(mem,level+112,count,count)
        mem.put_bytes(fresh, bytes(2176))
        mem.put_bytes(rows, bytes([0x56])*2176)
        for i in range(n):
            put(mem,rows+272*i,int(i>0),max(0,i-1),int(i+1<n),i+1)
            put(mem,rows+272*i+240,222+i)
        mem.put_bytes(order,bytes((k*13+cases)%256 for k in range(272)))
        put(mem,order+224,amount)

        def snapshot(base):
            return (mem.bytes_at(hdr,8)+mem.bytes_at(hdr+16,24)+mem.bytes_at(total,8)
                    +mem.bytes_at(level,128)+mem.bytes_at(base,2176))

        moves = []
        prior = bytes((cases+17*i)%256 for i in range(j*stride))
        if prior:
            mem.put_bytes(dst,prior)
        original = mem.bytes_at(rows,2176)
        data += struct.pack('<5Q',twin,*carry,args[b.RDX],j)
        data += prior + mem.bytes_at(order,272) + snapshot(rows)
        result = m.run(va,args)
        assert moves == [new,fresh] and result == n
        assert mem.read(hdr+8,8) == fresh and (fresh+272*n,272) in events
        assert mem.bytes_at(rows,2176) == original
        assert not prior or mem.bytes_at(dst,len(prior)) == prior
        at = len(data)
        data += struct.pack('<3Q',result,mem.read(vec,8),mem.read(vec+16,8))
        data += snapshot(fresh) + mem.bytes_at(new,len(prior)+77)
        if (j,n,carry,amount,count) == (3,3,(1,1),1,0):
            flips += [at+i for i in (0,8,16,24,32,40,48,56,176,184,
                                      192+24,192+272+8,192+816+224,2368,
                                      2368+len(prior)+16,2368+len(prior)+76)]
        cases += 1
    print('returns',cases,'unique PCs',len(m.seen))
check(data,flips)
