"""Evaluate growth and error dispatch with symbolic storage addresses."""
from replay import b, body, check, dst, hdr, image, put, rows, setup, struct


class Stop(Exception):
    pass


rel = {x: a for x, k, a, _ in image.relocations() if k == 8}
dispatch = [0x64df498, 0x64df490, 0x64df6b0]
slots = dispatch + [0x64df6a8, 0x64df6b8, 0x64df480, 0x64df588]
sites = [(0x64e5a28, 696), (0x64e4f88, 712), (0x64e5a30, 272)]
for slot in slots + [x for x, _ in sites] + [0x64e5a38]:
    print('R_X86_64_RELATIVE', hex(slot), hex(rel[slot]))
assert rel[0x64e5a30] == rel[0x64e5a38]
for start in [rel[x] for x in dispatch] + [0x5963650, 0x43bd550]:
    for i in body(start):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
data = bytearray()
flips = []
for kind, (slot, stride) in enumerate(sites):
    entry = rel[slot]
    for i in body(entry):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    m = b.Machine(image)
    mem = setup(m)
    for address in slots:
        mem.statics[address] = rel[address]
    m.real = frozenset([rel[x] for x in dispatch] + [0x5963650, 0x43bd550])

    def alloc(cpu, resize):
        global requested
        assert requested is None and resize == bool(old)
        if resize:
            assert cpu.regs[b.RDI] == dst
        requested = cpu.regs[b.RSI if resize else b.RDI]
        cpu.regs[b.RAX] = result

    def limit(cpu):
        assert requested is None
        raise Stop(0, 0)

    def null(cpu):
        assert requested == cpu.regs[b.RDI] and not result
        raise Stop(1, cpu.regs[b.RSI])

    m.slots[rel[0x64df480]] = lambda cpu: alloc(cpu, False)
    m.slots[rel[0x64df588]] = lambda cpu: alloc(cpu, True)
    m.slots[rel[0x64df6b8]] = limit
    m.slots[rel[0x64df6a8]] = null
    last = ((1 << 63)-8)//stride
    counts = [0]*3
    for old in [0, 1, 2, 3, 7, last//2-1, last//2, last//2+1, last]:
        for result in [0, rows]:
            mem.reset(32768)
            put(mem, hdr, old, dst, old)
            requested = None
            try:
                m.run(entry, {b.RDI: hdr})
            except Stop as e:
                path, align = e.args
            else:
                path, align = 2, 0
            counts[path] += 1
            cap, ptr, length = struct.unpack('<3Q', mem.bytes_at(hdr, 24))
            assert length == old and ptr == (rows if path == 2 else dst)
            print(kind, old, hex(result), path, requested, align, cap, hex(ptr))
            if old in [3, last//2+1] and not result:
                flips.extend(len(data)+8*i for i in range(3, 8))
            data += struct.pack('<8Q', kind, old, result, path, requested or 0,
                                align, cap, ptr if path == 2 else 0)
    print('stride', stride, 'limit/null/return', counts, 'PCs', len(m.seen))
check(data, flips)
