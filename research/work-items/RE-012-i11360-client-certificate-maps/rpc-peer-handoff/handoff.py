"""Continue selection to the first clock call inside the connector."""
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'rpc-peer-refill'))
from refill import (X, BASE, SNAP, REF, POP, machine, setup, refill, shuffle,
                    advance, require, compare, native)

SHARED = SNAP + 1024
DIAL = BASE + 0x2b0
ENTRY = 0x5a64aa0
CLOCK = 0x5a64d01


def handoff(m, seen, chain, state, split, lock, change):
    mem, r = m.memory, m.regs
    mem.write(BASE+0x270, 8, 0x12340000)
    mem.write(BASE+0x278, 8, SHARED)
    mem.write(BASE+0x2a4, 4, state | split << 8 | 0xaa0000 | chain << 24)
    mem.put_bytes(SHARED, b'\xcd'*96)
    mem.write(SHARED, 1, lock)
    mem.put_bytes(DIAL, b'\xee'*0xfa0)
    copies = []

    def copy(vm):
        dst, src, size = r[X.RDI], r[X.RSI], r[X.RDX]
        require(size == 0x4e0, 'copy size')
        copies.append((src, dst))
        mem.put_bytes(dst, mem.bytes_at(src, size))
        r[X.RAX] = dst

    mem.statics[0x64df508] = 0x64df508
    m.slots[0x64df508] = copy
    ip = mem.read(BASE+0x2a0, 4)
    out = [mem.read(REF+0x110, 8), ip]
    pc = advance(m, POP, {0x5a86af1, 0x5a85671}, seen)
    if pc == 0x5a86af1:
        require(mem.read(SHARED, 1) == lock and mem.bytes_at(SHARED+88, 5) == b'\xcd'*5,
                'failed acquire')
        return out + ['acquire']
    require(mem.read(SHARED, 1) == 1 and mem.read(SHARED+88, 1) == 0, 'locked update')
    out.append(mem.read(SHARED+89, 4))
    if change:
        mem.write(SHARED, 1, change)
    pc = advance(m, pc, {0x5a86b04, ENTRY}, seen)
    if pc == 0x5a86b04:
        require(mem.read(SHARED, 1) == change, 'release slow path')
        return out + ['release']
    require(mem.read(SHARED, 1) == 0 and r[X.RSI] == DIAL, 'unlock and argument')
    require(mem.read(DIAL+0x1d, 1) == 0, 'initial state')
    advance(m, pc, {CLOCK}, seen)
    stage = r[X.RSP]+0x1a68
    require(copies == [(DIAL+0x38, DIAL+0x520), (DIAL+0x520, stage)], 'copy chain')
    require(mem.read(DIAL, 8) == 0x12340000 and mem.read(DIAL+0x14, 4) == ip, 'context')
    require(mem.read(DIAL+0x1b, 2) == mem.read(stage+0x17d, 2) == 0, 'zero flags')
    require(mem.read(DIAL+0x518, 8) == mem.read(DIAL+0xf80, 8)
            == mem.read(DIAL+0xf88, 8), 'timeout copies')
    require(mem.read(DIAL+0xa00, 8) == 0x93ac68 and mem.read(DIAL+0xa08, 8) == 11,
            'stream label')
    require(mem.read(stage+0x30, 8) == 0x93ad04 and mem.read(stage+0x38, 8) == 29,
            'operation label')
    return out + [mem.read(DIAL+0x1a, 1), mem.read(stage+0x170, 4),
                  *mem.bytes_at(stage+0x17f, 3), mem.read(DIAL+0xf88, 8)]


def main():
    image = X.load_image()
    m = machine(image)
    m.real |= {ENTRY}
    seen, rows = set(), []
    for va, size in [(0x939598, 4), (0x4593d0, 8), (0x459718, 8),
                     (0x93ac68, 11), (0x93ad04, 29)]:
        print(hex(va), m.memory.bytes_at(va, size).hex(), file=sys.stderr)
    before = m.regs[:]
    roots = [0, 0x01020304, 0xffffffff, 0x80000001, 17]
    streams = [[x] + [0, 1 << 63]*3 for x in (0, 1 << 61, 1 << 63, 3 << 62)]
    data = ''.join(' '.join(map(str, [len(roots), *roots, *s]))+'\n' for s in streams)
    rust = subprocess.check_output([sys.argv[1]], input=data, text=True).splitlines()
    require(len(rust) == len(streams), 'selection rows')
    for stream, prior in zip(streams, rust):
        for chain in (0, 1, 255):
            for state in (0, 1):
                for split in (0, 1):
                    for lock, change in [(0, 0), (1, 0), (2, 0), (0, 2)]:
                        m.regs[:] = before
                        setup(m, 8, 7, roots, stream)
                        refill(m, seen)
                        require(shuffle(m, seen) == POP, 'selection')
                        case = [chain, state, split, lock, change]
                        result = handoff(m, seen, *case)
                        rows.append(([*case[:4], *prior.split()[:2], change],
                                     ' '.join(map(str, result))))
                        print(stream[0], *case, *result)
    require({0x5a856d1, 0x5a64af3, 0x5a64bd6, 0x5a64b2d} <= seen, 'dispatch')
    compare(sys.argv[2], rows)
    native(image, {image.fde(a)[0] for a in seen}, seen | {CLOCK, 0x5a86af1, 0x5a86b04})


if __name__ == '__main__':
    main()
