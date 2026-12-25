"""Static full-slab relocation through both shared inserts."""
from replay import (args, b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, total, vec)
from itertools import product

relative = {x: a for x, k, a, _ in image.relocations() if k == 8}
grow = 0x43bbd40
for ins in body(grow):
    print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str or '-')
new = b.HEAP_BASE + 9*4096
data = bytearray()
for twin, owner in enumerate(b.OWNERS):
    va = owner['insert']
    slot = 0x64e5a30 + 8*twin
    assert relative[slot] == grow
    print('R_X86_64_RELATIVE', hex(slot), hex(grow))
    for ins in body(va):
        if 0x21a <= ins.address-va < 0x252:
            print(hex(ins.address), ins.bytes.hex(), ins.mnemonic, ins.op_str or '-')
    m = b.Machine(image)
    mem = setup(m)
    mem.statics[slot] = grow
    m.real = frozenset([grow])

    def allocate(cpu):
        out, cap, ptr, target, align, size = [cpu.regs[r] for r in
            (b.RDI, b.RSI, b.RDX, b.RCX, b.R8, b.R9)]
        assert (cap, ptr, align, size) == (n, rows, 8, 272)
        events.append(('move', target))
        if cap:
            mem.copy(new, ptr, cap*size)
        put(mem, out, 0, new)

    m.calls[0x43bd550] = allocate
    cases = 0
    for n, carry, amount, count in product(range(5),
            [(1,0),(1,1),(1,2),(1,mask),(0,1)], [0,1,mask], [0,mask-1,mask]):
        mem.reset(45056)
        events.clear()
        put(mem,stack,*carry)
        put(mem,hdr,n,rows,n,count,n)
        put(mem,vec,3,dst,1)
        put(mem,total,mask-count)
        put(mem,level,int(n>0),0,int(n>0),max(0,n-1))
        put(mem,level+112,count,count)
        mem.put_bytes(new, bytes(2176))
        mem.put_bytes(rows, bytes([0x56])*2176)
        for i in range(n):
            put(mem,rows+272*i,int(i>0),max(0,i-1),int(i+1<n),i+1)
            put(mem,rows+272*i+240,222+i)
        mem.put_bytes(order,bytes((k*13+cases)%256 for k in range(272)))
        put(mem,order+224,amount)

        def snapshot(base):
            return (mem.bytes_at(hdr,8)+mem.bytes_at(hdr+16,24)+mem.bytes_at(total,8)
                    +mem.bytes_at(level,128)+mem.bytes_at(base,2176))

        original = mem.bytes_at(rows,2176)
        data += struct.pack("<4Q",twin,*carry,args[b.RDX])+mem.bytes_at(order,272)+snapshot(rows)
        result = m.run(va,args)
        assert mem.bytes_at(rows,2176) == original and mem.read(hdr+8,8) == new
        assert events.count(('move',mem.read(hdr,8))) == 1
        assert (new+272*n,272) in events and result == n
        dest, stride = next(x for x in events if isinstance(x,tuple))
        assert dest == dst+stride and mem.read(vec+16,8) == 2
        data += struct.pack("<2Q",result,stride)+snapshot(new)+mem.bytes_at(dest,77)
        cases += 1
    print('returns', cases, 'unique PCs',len(m.seen))
out = 304+2344
middle = (2*45+9)*(out+16+2344+77)+out+16
check(data,[out,out+16,out+24,out+40,out+56,out+16+168+224,
            middle+168+24,middle+168+272+8,middle+2344+16])
