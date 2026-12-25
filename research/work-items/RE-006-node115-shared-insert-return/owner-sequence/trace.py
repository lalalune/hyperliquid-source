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


def successor(cpu):
    cpu.keep_rdx = True
    cpu.regs[b.RAX] = int(found != mask)
    cpu.regs[b.RDX] = derived


def track(cpu):
    tracks.append((cpu.regs[b.RSI], cpu.regs[b.RDX] & 0xffffffff, cpu.regs[b.RCX]))


for twin, owner in enumerate(b.OWNERS):
    va = owner['insert']
    stride = 696+16*twin
    frame = stack-0x1c0-0x440-16*twin
    for entry in [owner['owner'],va]:
        for i in body(entry):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    m = b.Machine(image)
    mem = setup(m)
    m.real = {va}
    noop = lambda cpu: None
    m.calls = {owner['key']: noop, owner['lookup']: lookup, b.LEVEL_OP: noop,
               b.DERIVE: noop, b.NEXT: successor, b.TRACK: track}
    cases = keyed = wrapped = 0
    for free, head, flag, probe, old in product(
            [0,2,4], range(3), [0,1,256,2**32+1], [0,1,mask], [0,mask]):
        mem.reset(32768)
        events.clear()
        mem.put_bytes(level, bytes(128))
        mem.put_bytes(rows, bytes(1088))
        mem.put_bytes(ring, bytes([0xce])*96)
        put(mem, level+32, flag, 0, 3, ring, head, 0)
        put(mem, hdr, 4, rows, free, 0, 0)
        for i in range(free):
            put(mem, rows+272*i, 2, i+1)
        put(mem, vec, 4, dst, 0)
        put(mem, base+0x110, context, old)
        put(mem, frame+32, 17)
        mem.put_bytes(frame+64, bytes([37])*stride)
        data += struct.pack('<5Q',twin,free,context,old,ring)+mem.bytes_at(level,128)
        for k, (kind,found) in enumerate([(0,mask),(1,mask),(1,probe),(2,mask)]):
            tracks = []
            put(mem, derived, found)
            put(mem, arg, 0x1122334455667788+k, 0xdeadbeef-k)
            mem.put_bytes(order, bytes((k*19+j)%256 for j in range(272)))
            put(mem, order+176, 100)
            mem.write(order+210,1,twin)
            put(mem, order+216, kind+((42+k)<<32), k+1)
            put(mem, order+240, 123+k)
            data += struct.pack('<Q',found)+mem.bytes_at(arg,12)+mem.bytes_at(order,272)
            result = m.run(owner['owner'],{b.RDI:base,b.RSI:order,b.RDX:arg,b.RCX:vec})
            assert result == k and mem.read(vec+16,8) == k+1
            assert tracks == ([(123+k,42+k,k)] if kind == 1 else [])
            assert mem.read(hdr+8,8) == rows and mem.read(vec+8,8) == dst
            keyed += kind == 1
            wrapped += kind == 1 and head+k-1 >= 3
            if cases in (0,144) and k in (0,2):
                flips.extend(len(data)+x for x in (0,48+32,48+72,176+8,1264+12,
                                                   1264+27,1360+16,1360+77,1360+stride))
            data += (struct.pack('<Q',result)+mem.bytes_at(hdr,8)+mem.bytes_at(hdr+16,24)
                     +mem.bytes_at(base+0x118,8)+mem.bytes_at(level,128)+mem.bytes_at(rows,1088)
                     +mem.bytes_at(ring,96)+mem.bytes_at(dst+k*stride,stride)
                     +mem.bytes_at(frame+32,8)+mem.bytes_at(frame+64,stride))
        cases += 1
    print('sequences calls keyed wraps PCs',cases,4*cases,keyed,wrapped,len(m.seen))
check(data,flips)
