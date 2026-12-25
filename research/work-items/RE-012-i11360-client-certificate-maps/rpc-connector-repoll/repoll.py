"""Carry a single registered stream across successive connector polls."""
from pathlib import Path
import sys
from itertools import product

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-connector-errno'))
from outcome import (X, DIAL, REGISTER, start, outcome, advance, require, native, compare)

READY, TIMER = 0x5ab3fd5, 0x5a67089
OWNER = DIAL+0xc18


def poll(m, seen, state, rc, count, budget, remaining, error):
    mem, r = m.memory, m.regs
    require(outcome(m, set(), state, rc, 115)[3] == 'register', 'registration')
    def registered(vm):
        ptr = r[X.RDI]
        for i, word in enumerate((0, 0x1234, 0x5678)):
            mem.write(ptr+8*i, 8, word)

    m.stub(registered)
    seen.add(REGISTER)
    pc = REGISTER+5
    history = []
    for i in range(count+1):
        advance(m, pc, {READY}, seen)
        seen.add(READY)
        require(r[X.RSI] == OWNER+0x90 and r[X.RCX] == 1, 'ready args')
        fd = mem.read(r[X.RSI]+24, 4)
        context = r[X.RDX]
        if i:
            require(context == 0x7000+i*16, 'new task')
        require(mem.read(OWNER+0x98, 8) == 0x1234, 'registration retained')

        def readiness(vm):
            mem.write(r[X.RDI]+9, 1, 3 if i < count else 0)

        m.stub(readiness)
        if i == count:
            break
        advance(m, READY+6, {TIMER}, seen)
        seen.add(TIMER)
        require(r[X.RDX] == context, 'task')
        timer = r[X.RSI]
        require(timer == DIAL+0xa20 and mem.read(timer+0x68, 4) == 123, 'timer')
        flags = r[X.RDI]
        m.stub(lambda vm: r.__setitem__(X.RAX, 1))
        advance(m, TIMER+6, {0x5a86a90}, seen)
        seen.add(0x5a86a90)
        require(r[X.RBP] == DIAL, 'caller')
        tags = [mem.read(OWNER+x, 1) for x in (0xbc, 0xc0, 0x60, 0xe8)]
        tags += [mem.read(DIAL+x, 1) for x in (0xc0e, 0xf92, 0xf98, 0x1d)]
        history.append(''.join(map(str, [fd, flags, r[X.R14], *tags])))
        # Supply the next poll at the caller's argument setup.
        mem.write(r[X.RSP], 8, 0x7000+(i+1)*16)
        advance(m, 0x5a856bf, {0x5a64ee6}, seen)
        seen.update((0x5a64ee6, 0x5a64f1d, 0x5a64f22))
        r[X.RAX] = 1
        advance(m, 0x5a64eeb, {0x5a64f1d}, seen)
        r[X.RCX], m.zf = budget, remaining == 0
        pc = 0x5a64f27

    advance(m, READY+6, {0x5ab4026}, seen)
    seen.add(0x5ab4026)
    args = [r[X.RDI], r[X.RSI], r[X.RDX], mem.read(r[X.R8], 4)]
    def option(vm):
        mem.write(r[X.RCX], 4, error)
        r[X.RAX] = 0

    m.stub(option)
    stop = advance(m, 0x5ab402c, {0x5ab403b, 0x5ab407a}, seen)
    seen.add(stop)
    return [','.join(history), context, mem.read(timer+0x60, 8), *args,
            hex(stop), r[X.RBP]]


def main():
    image, m = start()
    initial, seen, rows = m.regs[:], set(), []
    for base, index in ((0x939598, 3), (0x93960c, 3), (0x93962c, 3),
                        (0x93961c, 3), (0x939fe8, 3), (0x939ff8, 4),
                        (0x93a00c, 3), (0x93a01c, 3)):
        slot = base+4*index
        raw = m.memory.bytes_at(slot, 4)
        print(hex(slot), raw.hex(), hex(base+int.from_bytes(raw, 'little', signed=True)),
              file=sys.stderr)
    for case in product((0, 1), (-1, 0), (1, 2, 8), (0, 1), (0, 1), (0, 111, 115)):
        m.regs[:] = initial
        out = poll(m, seen, *case)
        rows.append((case, ' '.join(map(str, out))))
        print(*case, *out)
    native(image, {image.fde(a)[0] for a in seen}, seen)
    compare(sys.argv[1], rows)


if __name__ == '__main__':
    main()
