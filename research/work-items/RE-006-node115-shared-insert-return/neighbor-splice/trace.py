"""Compare complete normal returns with capacity already available."""
from replay import (args, b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, total, vec)
from itertools import product

data = bytearray()
for twin, owner in enumerate(b.OWNERS):
    va = owner['insert']
    ops = body(va)
    for i in ops:
        if i.address >= va+0x1c8:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    m = b.Machine(image)
    mem = setup(m)
    cases = diagnostics = 0
    for n, reuse, carry, amount, prior, count in product(
            [0,2], [False,True], [(1,0),(1,1),(1,2),(1,mask),(0,1),(2**32+1,1)],
            [0,1,mask], [0,1,mask], [0,mask-1,mask]):
        mem.reset(32768)
        events.clear()
        put(mem,stack,*carry)
        put(mem,hdr,4,rows,n+reuse,count,n)
        put(mem,vec,3,dst,1)
        put(mem,total,prior)
        put(mem,level, int(n>0),0,int(n>0),int(n>0))
        put(mem,level+112,mask-prior,count)
        if n:
            put(mem,rows,0,77,1,1)
            put(mem,rows+272,1,0,0,99)
            put(mem,rows+240,222)
            put(mem,rows+272+240,333)
        if reuse:
            put(mem,rows+272*n,2,n+1)
        mem.put_bytes(order,bytes((k*13+cases)%256 for k in range(272)))
        put(mem,order+224,amount)

        def snapshot():
            return (mem.bytes_at(hdr,8)+mem.bytes_at(hdr+16,24)+mem.bytes_at(total,8)
                    +mem.bytes_at(level,128)+mem.bytes_at(rows,1088))

        data += struct.pack("<4Q",twin,*carry,args[b.RDX])+mem.bytes_at(order,272)+snapshot()
        result = m.run(va,args)
        assert result == n and mem.read(vec+16,8) == 2
        assert events.count("overflow") == (amount+prior > mask)+(amount+mask-prior > mask)
        diagnostics += events.count("overflow")
        dest, stride = next(x for x in events if isinstance(x,tuple))
        assert dest == dst+stride and mem.read(hdr+8,8) == rows
        data += struct.pack("<2Q",result,stride)+snapshot()+mem.bytes_at(dest,77)
        cases += 1
    print("normal returns diagnostics unique visited PCs",cases,diagnostics,len(m.seen))
# First empty append, then middle splice in an occupied list.
out = 32+272+1256
middle = (2*6*27+27)*2909
check(data,[out,out+16+8,out+16+24,out+16+40,out+16+56,out+16+152,
            out+16+160,out+16+168+224,middle+out+16+168+24,
            middle+out+16+168+272+8,middle+out+16+1256+16])
