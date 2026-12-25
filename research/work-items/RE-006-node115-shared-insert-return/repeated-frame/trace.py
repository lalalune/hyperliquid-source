"""Follow four calls with a single stack and heap, including reuse then append."""
from itertools import product
from replay import (args, b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, total, vec)

data = bytearray()
flips = []
for twin, owner in enumerate(b.OWNERS):
    va = owner['insert']
    stride = 696+16*twin
    frame = stack-0x440-16*twin
    for i in body(owner['owner']):
        if (i.mnemonic, i.op_str) == ('call', hex(va)):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    for i in body(va):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    m = b.Machine(image)
    mem = setup(m)
    cases = changed = 0
    for free, probe, old, seed in product(range(5), [0,1,2,mask], [0,mask], [5,219]):
        mem.reset(32768)
        events.clear()
        mem.put_bytes(level, bytes(128))
        mem.put_bytes(rows, bytes(1088))
        put(mem, hdr, 4, rows, free, old, 0)
        for i in range(free):
            put(mem, rows+272*i, 2, i+1)
        put(mem, vec, 4, dst, 0)
        put(mem, total, old)
        put(mem, frame+32, seed)
        initial = bytes((seed+i*23)%256 for i in range(stride))
        mem.put_bytes(frame+64, initial)
        data += struct.pack('<5Q', twin, free, old, seed, args[b.RDX])+initial
        for k, carry in enumerate([(0,0),(1,probe),(1,0),(0,mask)]):
            put(mem, stack, *carry)
            mem.put_bytes(order, bytes((seed+17*k+3*j)%256 for j in range(272)))
            put(mem, order+224, k+1)
            data += struct.pack('<QQ', *carry)+mem.bytes_at(order,272)
            result = m.run(va,args)
            assert result == k and mem.read(vec+16,8) == k+1
            out = mem.bytes_at(dst+k*stride,stride)
            changed += out[77:] != initial[77:]
            if cases in (0,64) and k == 3:
                flips.extend(len(data)+x for x in (0,32,40,168,176+272*3+24,1264,1264+77,1264+stride,1272+stride+271))
            data += (struct.pack('<Q',result)+mem.bytes_at(hdr,8)+mem.bytes_at(hdr+16,24)
                     +mem.bytes_at(total,8)+mem.bytes_at(level,128)+mem.bytes_at(rows,1088)
                     +out+mem.bytes_at(frame+32,8)+mem.bytes_at(frame+64,stride))
        cases += 1
    print('sequences calls changed suffixes PCs',cases,4*cases,changed,len(m.seen))
check(data,flips)
