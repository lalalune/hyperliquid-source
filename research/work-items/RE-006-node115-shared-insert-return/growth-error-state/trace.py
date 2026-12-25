"""Stop at the common error call, without running the handler."""
from replay import (args, b, body, check, dst, events, hdr, image, level, mask,
                    order, put, rows, setup, stack, struct, total, vec)
from itertools import product


class Stop(Exception):
    pass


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
            if start == va and not 0x16c <= i.address-va <= 0x227:
                continue
            if start == b.OWNERS[twin]['owner'] and (i.mnemonic, i.op_str) != ('call', hex(va)):
                continue
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')

    def allocate(cpu, resize):
        global failure, moved
        amount = cpu.regs[b.RSI if resize else b.RDI]
        assert resize == (moved or n != 0)
        if resize:
            assert cpu.regs[b.RDI] == (rows if moved else dst)
        assert amount == (4*272 if moved else max(4, 2*n)*stride)
        if second and not moved:
            if n:
                mem.copy(new, dst, n*stride)
            cpu.regs[b.RAX] = new
            moved = True
        else:
            assert moved == second
            failure = (8, amount)
            cpu.regs[b.RAX] = 0

    def stop(cpu):
        assert failure == (cpu.regs[b.RDI], cpu.regs[b.RSI])
        raise Stop

    m.slots[relative[0x64df480]] = lambda cpu: allocate(cpu, False)
    m.slots[relative[0x64df588]] = lambda cpu: allocate(cpu, True)
    m.slots[error] = stop
    cases = 0
    for second, n, carry, counter, old in product(
            [False, True], [0, 1, 3, 7], [(1, 0), (1, 1), (0, 0), (1, mask)],
            [2, mask-1, mask], [0, mask-1, mask]):
        failure = None
        moved = False
        stride = 696 + 16*twin
        mem.reset(57344)
        events.clear()
        put(mem, stack, *carry)
        put(mem, hdr, 2, rows, 2, counter, 2)
        put(mem, rows, 0, 0, 1, 1)
        put(mem, rows+272, 1, 0, 0, 0)
        put(mem, rows+240, 222)
        put(mem, rows+512, 333)
        put(mem, level, 1, 0, 1, 1)
        put(mem, level+112, 0, 2)
        put(mem, total, old)
        put(mem, vec, n, dst, n)
        mem.put_bytes(order, bytes((cases+13*i)%256 for i in range(272)))
        put(mem, order+224, 1)
        prior = bytes((cases+17*i)%256 for i in range(n*stride))
        if prior:
            mem.put_bytes(dst, prior)
        original = mem.bytes_at(rows, 544) + mem.bytes_at(level, 128)
        data += struct.pack('<8Q', twin, second, n, *carry, counter, old, args[b.RDX])
        data += mem.bytes_at(order, 272) + original[:544] + prior
        try:
            m.run(va, args)
        except Stop:
            pass
        else:
            raise AssertionError('expected error')
        assert original == mem.bytes_at(rows, 544) + mem.bytes_at(level, 128)
        assert not prior or mem.bytes_at(dst, len(prior)) == prior
        assert mem.read(hdr+8, 8) == rows
        assert mem.read(vec+8, 8) == (new if second else dst)
        assert events.count('overflow') == int(old == mask)
        at = len(data)
        data += b''.join(mem.bytes_at(x, 8) for x in
                         (total, hdr, hdr+16, hdr+24, hdr+32, vec, vec+16))
        data += mem.bytes_at(order, 272)
        if second:
            data += mem.bytes_at(new, n*stride+77)
        if (n, carry, counter, old) == (3, (1, 1), 2, 0):
            flips += [at+i for i in (0, 8, 16, 24, 32, 40, 48, 56, 72, 80)]
            if second:
                flips += [at+328, at+328+n*stride+76]
        cases += 1
    print('stops', cases, 'unique PCs', len(m.seen))
check(data, flips)
