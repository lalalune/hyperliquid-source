"""Interpret both owner FDEs with the real insert edges, synthetic helpers."""
from itertools import product
from replay import (b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, vec)

data = bytearray()
flips = []
base = hdr-128
arg = order+512
ring = order+1024
derived = order+2048
context = 0x12349876


def lookup(cpu):
    cpu.regs[b.RAX] = level


def track(cpu):
    tracks.append((cpu.regs[b.RSI], cpu.regs[b.RDX] & 0xffffffff, cpu.regs[b.RCX]))


search = 0x57f2e20
for entry in [b.DERIVE, search, b.NEXT]:
    for i in body(entry):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')

keys = [(mask,2**32-1),(0,45),(125,45),(125,45),(126,45),(0,44),(mask,0)]
for twin, owner in enumerate(b.OWNERS):
    va = owner['insert']
    stride = 696+16*twin
    frame = stack-0x1c0-0x440-16*twin
    for entry in [owner['owner'],va]:
        for i in body(entry):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    m = b.Machine(image)
    mem = setup(m)
    m.real = {va, b.DERIVE, search, b.NEXT}
    noop = lambda cpu: None
    m.calls = {owner['key']: noop, owner['lookup']: lookup, b.LEVEL_OP: noop,
               b.TRACK: track}
    cases = keyed = wrapped = 0
    flag = 0
    for free, head, start, count, query in product(
            [0,4], [2], range(7), range(8), [0,124,125,126,mask]):
        old = mask
        mem.reset(32768)
        events.clear()
        mem.put_bytes(level, bytes(128))
        mem.put_bytes(rows, bytes(1088))
        mem.put_bytes(ring, bytes([0xce])*96)
        put(mem, level+32, flag, 0, 3, ring, head, 0)
        put(mem, level+80, 7, derived, start, count)
        mem.put_bytes(derived, bytes([0xaf])*168)
        for n,(key,priority) in enumerate(keys[:count]):
            put(mem, derived+24*((start+n)%7), key, priority+(0xdeadbeef<<32), (n == 4 or n == 1))
        put(mem, hdr, 4, rows, free, 0, 0)
        for i in range(free):
            put(mem, rows+272*i, 2, i+1)
        put(mem, vec, 4, dst, 0)
        put(mem, base+0x110, context, old)
        put(mem, frame+32, 17)
        mem.put_bytes(frame+64, bytes([37])*stride)
        data += struct.pack('<5Q',twin,free,context,old,ring)+mem.bytes_at(level,128)
        if start == 5 and count == 7 and query == 125 and free == 0:
            flips.append(len(data)+24*((start+4)%7)+16)
        data += mem.bytes_at(derived,168)
        for k, kind in enumerate([0,0,1]):
            tracks = []
            put(mem, arg, 0x1122334455667788+k, 0xdeadbeef-k)
            mem.put_bytes(order, bytes((k*19+j)%256 for j in range(272)))
            put(mem, order+176, 100)
            mem.write(order+210,1,twin)
            put(mem, order+216, kind+((43+k)<<32), k+1)
            put(mem, order+240, query)
            data += mem.bytes_at(arg,12)+mem.bytes_at(order,272)
            result = m.run(owner['owner'],{b.RDI:base,b.RSI:order,b.RDX:arg,b.RCX:vec})
            assert result == k and mem.read(vec+16,8) == k+1
            assert tracks == ([(query,43+k,k)] if kind == 1 else [])
            assert mem.read(hdr+8,8) == rows and mem.read(vec+8,8) == dst
            keyed += kind == 1
            wrapped += kind == 1 and start+count > 7
            if cases in (0,222) and k in (0,2):
                flips.extend(len(data)+x for x in (0,48+32,48+72,176+8,1328+12,
                                                   1328+27,1360+16,1360+77,1360+stride))
            data += (struct.pack('<Q',result)+mem.bytes_at(hdr,8)+mem.bytes_at(hdr+16,24)
                     +mem.bytes_at(base+0x118,8)+mem.bytes_at(level,128)+mem.bytes_at(rows,1088)
                     +mem.bytes_at(ring,96)+mem.bytes_at(dst+k*stride,stride)
                     +mem.bytes_at(frame+32,8)+mem.bytes_at(frame+64,stride))
        cases += 1
    print('sequences calls keyed split-deques PCs',cases,3*cases,keyed,wrapped,len(m.seen))
    assert {search,b.DERIVE,b.NEXT,0x59119f6+0x2a0*twin,0x591198c+0x2a0*twin} <= m.seen
check(data,flips)
