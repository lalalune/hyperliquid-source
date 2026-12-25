"""Trace a depleted outbound ring from the elapsed poll through one refill."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'rpc-peer-shuffle'))
from shuffle import (X, BASE, QUEUE, SLOTS, REF, DRAW, START, completed,
                     native, require, compare, run)

SNAP = SLOTS + 1024
ROOTS = SNAP + 32
APPEND = 0x57bb960
EMPTY = 0x5a8531c
POP = 0x5a854f0


def advance(m, pc, stops, seen):
    for _ in range(5000):
        if pc in stops:
            return pc
        seen.add(pc)
        if pc in (0x56460c1, 0x57bbb85):
            pc = {0x56460c1: 0x56460d0, 0x57bbb85: 0x57bbb90}[pc]
        else:
            pc = m.step(X.decode(m.read_code, pc))
    raise ValueError(hex(pc))


def shuffle(m, seen):
    run(m, START, {0x564605e}, seen)
    require(m.regs[X.RDI] == QUEUE, 'shuffle input')
    m.regs[X.RAX] = REF
    pc = advance(m, 0x5646080, {EMPTY, POP}, seen)
    require(m.memory.read(REF, 8) == 9, 'handle')
    return pc


def setup(m, cap, head, roots, stream):
    mem = m.memory
    for i, v in enumerate((cap, SLOTS, head, 0)):
        mem.write(QUEUE + 8*i, 8, v)
    mem.write(BASE + 0x280, 8, SNAP)
    for i, v in enumerate((len(roots)+1, ROOTS, len(roots))):
        mem.write(SNAP + 8*i, 8, v)
    for i, v in enumerate(roots):
        mem.write(ROOTS + 4*i, 4, v)
    mem.put_bytes(SLOTS-4, b'\xcc' * (4*cap+8))
    mem.write(REF, 8, 9)
    mem.write(REF + 0x110, 8, 0)
    for i, v in enumerate(stream):
        mem.write(REF + 16 + 8*i, 8, v)


def machine(image):
    m = completed(image)
    m.real |= {DRAW, APPEND}
    mem = m.memory
    mem.statics.update({0x64f01a8: 0, 0x64f0198: 0})
    reloc = image.relative()
    for slot, target in [(0x64e0990, 0x1629690), (0x64e0ae8, 0x5c9b830)]:
        require(reloc[slot] == target, 'indirect target')
        mem.statics[slot] = target
        print(hex(slot), hex(target), file=sys.stderr)
    m.slots[0x1629690] = lambda vm: mem.write(vm.regs[X.RDI], 12, 0)
    m.slots[0x5c9b830] = lambda vm: None
    return m


def refill(m, seen):
    require(shuffle(m, seen) == EMPTY, 'depleted')
    advance(m, EMPTY, {APPEND}, seen)
    r = m.regs
    require((r[X.RDI], r[X.RSI], r[X.RDX]) ==
            (QUEUE, ROOTS, ROOTS + 4*m.memory.read(SNAP+16, 8)), 'append args')
    require(m.memory.read(QUEUE+16, 16) == 0, 'reset')
    advance(m, APPEND, {START}, seen)


def main():
    image = X.load_image()
    m = machine(image)
    seen, rows = set(), []
    mem = m.memory
    before = m.regs[:]
    for n in (0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 24, 25, 31):
        roots = ([0, 0xffffffff, 0, 0x01020304] + list(range(4, n)))[:n]
        for cap in (n, n+3):
            for head in sorted({0, max(0, cap-1)}):
                for first in ([0] if n < 2 else [0, 1 << 63, 1 << (64-n.bit_length())]):
                    stream = [first] + [0, 1 << 63]*15
                    m.regs[:] = before
                    setup(m, cap, head, roots, stream)
                    refill(m, seen)
                    require(mem.read(QUEUE+24, 8) == n, 'length')
                    require(mem.bytes_at(SLOTS, 4*n) == mem.bytes_at(ROOTS, 4*n), 'copy')
                    pc = shuffle(m, seen)
                    require(pc == (POP if n else EMPTY), 'continuation')
                    require(mem.read(QUEUE+24, 8) == max(0, n-1), 'remaining')
                    require(mem.read(QUEUE+16, 8) == int(n > 0 and cap > 1), 'head')
                    require(mem.bytes_at(SLOTS-4, 4) + mem.bytes_at(SLOTS+4*n, 4*(cap-n+1))
                            == b'\xcc' * (4*(cap-n+2)), 'sentinels')
                    result = [mem.read(REF+0x110, 8)]
                    if n:
                        result.append(mem.read(BASE+0x2a0, 4))
                        result.extend(mem.read(SLOTS+4*i, 4) for i in range(1, n))
                    output = ' '.join(map(str, result))
                    rows.append(([n, *roots, *stream], output))
                    print(n, cap, head, first, hex(pc), output)
    require({0x5a85458, 0x5a85301, 0x57bbb90, 0x57bbbb0, DRAW} <= seen, 'coverage')
    compare(sys.argv[1], rows)
    native(image, {image.fde(a)[0] for a in seen}, seen)


if __name__ == '__main__':
    main()
