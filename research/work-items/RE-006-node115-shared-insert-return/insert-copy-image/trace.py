"""Compare complete synthetic record and order images at the pre-slab cut."""
from itertools import product
from replay import (args, b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, total, vec)


class Cut(Exception):
    pass


class Copy(b.Machine):
    def step(self, row):
        if row.va == va+0x1c8:
            raise Cut
        return super().step(row)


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
        if i.address < va+0x1c8:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    m = Copy(image)
    mem = setup(m)
    counts = [0]*4
    for tag, idx, kind, scratch, old in product(
            [0,1,2,2**32+1,mask], [0,1,2,mask], [0,1,2,2**32+2],
            [0,mask,0x1122334455667788], [0,mask]):
        mem.reset(32768)
        events.clear()
        put(mem, stack, tag, idx)
        put(mem, frame+32, scratch)
        seed = bytes((scratch+37*i)%256 for i in range(stride))
        mem.put_bytes(frame+64, seed)
        put(mem, hdr, 2, rows, 2)
        put(mem, level+16, 1, 83)
        put(mem, total, old)
        put(mem, vec, 3, dst, 1)
        original = bytes((k*7+idx)%256 for k in range(272))
        mem.put_bytes(order, original)
        for j in range(2):
            put(mem, rows+272*j, kind, 31+j)
            put(mem, rows+272*j+240, 111+j)
        data += struct.pack('<6Q',twin,tag,idx,scratch,old,args[b.RDX])
        data += original+mem.bytes_at(rows,544)+seed
        try:
            m.run(va,args)
        except Cut:
            pass
        else:
            raise AssertionError('missing cut')
        assert events[-1] == (dst+stride,stride) and mem.read(vec+16,8) == 2
        branch = 0 if tag != 1 else 1 if idx >= 2 else 2 if kind == 2 else 3
        if not counts[branch]:
            flips += [len(data)+i for i in (0,24,32,280+16,280+77,280+stride-1)]
        counts[branch] += 1
        data += mem.bytes_at(total,8)+mem.bytes_at(order,272)+mem.bytes_at(dst+stride,stride)
    print('stride',stride,'tag miss, bounds miss, vacant, hit',counts)
check(data, flips)
