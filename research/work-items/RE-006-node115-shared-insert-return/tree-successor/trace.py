"""Interpret both owner FDEs with the real insert edges, synthetic helpers."""
from itertools import product
from replay import (b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, vec)

data = bytearray()
flips = []
base = hdr-128
arg = order+512
ring = order+1024
context = 0x12349876


def lookup(cpu):
    cpu.regs[b.RAX] = level


def track(cpu):
    tracks.append((cpu.regs[b.RSI], cpu.regs[b.RDX] & 0xffffffff, cpu.regs[b.RCX]))


search = 0x4d3a440
addresses = set()
jumps = {}
for entry in [b.DERIVE, search, b.NEXT]:
    for i in body(entry):
        addresses.add(i.address)
        if i.mnemonic == 'jmp' and i.op_str in ('rsi','r14'):
            jumps[i.address] = b.Insn(i.address, i.size, 'regjump',
                                      a={'rsi':b.RSI,'r14':b.R14}[i.op_str])
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')


class TreeMachine(b.Machine):
    # The common decoder stops at ff e6. Interpret only the two register
    # forms above, checking destinations against decoded instruction starts.
    def step(self, row):
        if row.op == 'regjump':
            target = self.regs[row.a]
            assert target in addresses and search <= target < 0x4d3ab20
            edges.add((row.va, target))
            return target
        if row.op == 'movsxd' and search <= row.va < 0x4d3ab20:
            addr = self.address(row.b)
            tables.add((addr, self.memory.bytes_at(addr,4).hex()))
        return super().step(row)


root = b.HEAP_BASE + 0x9000
edges, tables = set(), set()


def build(depth, parent=0, edge=0):
    addr = root+384*len(nodes)
    nodes.append(addr)
    put(mem,addr+176,parent)
    mem.write(addr+272,2,edge)
    count = 1 if not parent and depth else 5
    mem.write(addr+274,2,count)
    for n in range(count+1):
        if depth:
            put(mem,addr+280+8*n,build(depth-1,addr,n))
        if n < count:
            j = len(keys)
            keys.append((2*j,46-j//5))
            put(mem,addr+16*n,*keys[-1])
            put(mem,addr+184+8*n,(j+phase)%2)
    return addr


for twin, owner in enumerate(b.OWNERS):
    va = owner['insert']
    stride = 696+16*twin
    frame = stack-0x1c0-0x440-16*twin
    for entry in [owner['owner'],va]:
        for i in body(entry):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    m = TreeMachine(image)
    m.cache.update(jumps)
    mem = setup(m)
    m.real = {va, b.DERIVE, search, b.NEXT}
    noop = lambda cpu: None
    m.calls = {owner['key']: noop, owner['lookup']: lookup, b.LEVEL_OP: noop,
               b.TRACK: track}
    cases = keyed = 0
    for depth, phase, j, delta in product([-1,0,1,2],range(2),
                                         [0,1,4,5,6,10,11,34,35,36,70,71],[-1,0,1]):
        free, head, old = phase*4, 2, mask
        query, priority = (2*j+delta)&mask,46-j//5
        mem.reset(65536)
        mem.put_bytes(level, bytes(128))
        mem.put_bytes(rows, bytes(1088))
        mem.put_bytes(ring, bytes([0xce])*96)
        events.clear()
        nodes, keys = [], []
        ptr = build(depth) if depth >= 0 else 0
        put(mem,level+32,0,0,3,ring,head,0)
        put(mem,level+80,1<<63,ptr,max(depth,0),len(keys))
        put(mem, hdr, 4, rows, free, 0, 0)
        for i in range(free):
            put(mem, rows+272*i, 2, i+1)
        put(mem, vec, 4, dst, 0)
        put(mem, base+0x110, context, old)
        put(mem, frame+32, 17)
        mem.put_bytes(frame+64, bytes([37])*stride)
        data += struct.pack('<5Q',twin,free,context,old,ring)+mem.bytes_at(level,128)
        data += struct.pack('<QQ',root,len(nodes))+mem.bytes_at(root,384*len(nodes))
        if depth == 2 and j == 35 and delta == -1:
            flips.append(len(data)-384*len(nodes)+184)
        for k, kind in enumerate([0,0,1]):
            tracks = []
            put(mem, arg, 0x1122334455667788+k, 0xdeadbeef-k)
            mem.put_bytes(order, bytes((k*19+j)%256 for j in range(272)))
            put(mem, order+176, 100)
            mem.write(order+210,1,twin)
            put(mem, order+216, kind+((priority)<<32), k+1)
            put(mem, order+240, query)
            data += mem.bytes_at(arg,12)+mem.bytes_at(order,272)
            result = m.run(owner['owner'],{b.RDI:base,b.RSI:order,b.RDX:arg,b.RCX:vec})
            assert result == k and mem.read(vec+16,8) == k+1
            assert tracks == ([(query,priority,k)] if kind == 1 else [])
            assert mem.read(hdr+8,8) == rows and mem.read(vec+8,8) == dst
            keyed += kind == 1
            if cases in (0,222) and k in (0,2):
                flips.extend(len(data)+x for x in (0,48+32,48+72,176+8,1328+12,
                                                   1328+27,1360+16,1360+77,1360+stride))
            data += (struct.pack('<Q',result)+mem.bytes_at(hdr,8)+mem.bytes_at(hdr+16,24)
                     +mem.bytes_at(base+0x118,8)+mem.bytes_at(level,128)+mem.bytes_at(rows,1088)
                     +mem.bytes_at(ring,96)+mem.bytes_at(dst+k*stride,stride)
                     +mem.bytes_at(frame+32,8)+mem.bytes_at(frame+64,stride))
        cases += 1
    print('sequences calls keyed PCs',cases,3*cases,keyed,len(m.seen))
    assert {search,b.DERIVE,b.NEXT,0x59119f6+0x2a0*twin,0x591198c+0x2a0*twin} <= m.seen
    assert {0x4e18980,0x4e189d0,0x4e18a07,0x4dce699} <= m.seen
for addr, raw in sorted(tables):
    print("table",hex(addr),raw)
for a,c in sorted(edges):
    print("jump",hex(a),hex(c))
check(data,flips)
