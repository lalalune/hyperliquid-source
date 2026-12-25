"""Trace a peer root to the Linux connect argument, without a socket."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-connector-clock'))
from sample import (X, CONFIG, DIAL, READY, POP, CTX, prepare, setup,
                    refill, shuffle, handoff, advance, require, native, compare)

STREAM, SOCKET = 0x5ab3b90, 0x475b2e0
CONNECT = 0x475b38b


def trace(m, seen, ip, chain, state, split, probe):
    mem, r = m.memory, m.regs
    setup(m, 8, 7, [ip], [0]*4)
    refill(m, set())
    require(shuffle(m, set()) == POP, 'single peer')
    selected = handoff(m, seen, chain, state, split, 0, 0)
    require(ip == selected[1] == selected[2] == selected[4], 'selected')
    sp = r[X.RSP]
    times = [31, 17]

    def clock(vm):
        require(r[X.RDI] == 1, 'clock id')
        mem.write(r[X.RSI], 8, times.pop())
        mem.write(r[X.RSI]+8, 8, 123)
        r[X.RAX] = 0

    def context(vm):
        r[X.RAX], r[X.RDX] = 0, CONFIG
        vm.keep_rdx = True
        mem.write(CONFIG+0x2d0, 4, 0)

    m.slots[mem.statics[0x64e1248]] = clock
    m.slots[CTX] = context
    advance(m, 0x5a64d01, {READY}, seen)
    stage = sp+0x1a68
    require(mem.read(stage+0x17d, 2) == 0, 'port index and state')
    if probe:
        mem.write(stage+0x17d, 1, probe)
    copies = []

    def copy(vm):
        dst, src, size = r[X.RDI], r[X.RSI], r[X.RDX]
        require(size in (0x4e0, 0x550), 'size')
        copies.append((src, dst, size))
        mem.put_bytes(dst, mem.bytes_at(src, size))
        r[X.RAX] = dst

    m.slots[0x64df508] = copy
    advance(m, READY, {0x5a64ee6}, seen)
    require(copies == [(stage, sp+0x3e0, 0x4e0), (sp+0x370, sp+0x1480, 0x550),
                       (sp+0x1480, DIAL+0xa20, 0x550)], 'envelope')
    require(mem.bytes_at(DIAL+0xa20, 0x70) == mem.bytes_at(sp+0x968, 0x70), 'timer')
    # Supply FS reads for initialized TLS and active budget.
    r[X.RAX] = 1
    advance(m, 0x5a64eeb, {0x5a64f1d}, seen)
    r[X.RCX] = 1
    m.zf = False
    advance(m, 0x5a64f27, {STREAM}, seen)
    owner = DIAL+0xc18
    require(r[X.RDI] == sp+0xfa0 and r[X.RSI] == owner, 'stream ABI')
    advance(m, STREAM, {SOCKET}, seen)
    saved = mem.bytes_at(owner+0x20, 8)
    require(saved == mem.bytes_at(r[X.RSI], 8) == mem.bytes_at(DIAL+0xa90, 8), 'address')
    advance(m, SOCKET, {0x475b303}, seen)
    require((r[X.RDI], r[X.RSI], r[X.RDX]) == (2, 0x80801, 0), 'socket ABI')
    def descriptor(vm):
        r[X.RAX] = 37

    m.stub(descriptor)
    advance(m, 0x475b309, {CONNECT}, seen)
    require((r[X.RDI], r[X.RDX]) == (37, 16), 'connect ABI')
    return [mem.read(DIAL+0xa80, 8), mem.read(DIAL+0xa88, 4),
            mem.bytes_at(DIAL+0xc08, 4).hex(), saved.hex(), mem.bytes_at(r[X.RSI], 16).hex()]


def main():
    image, m = prepare()
    require(image.relative()[0x64e7788] == SOCKET, 'socket helper')
    m.memory.statics[0x64e7788] = SOCKET
    m.real |= {STREAM, SOCKET}
    for va, size in [(0x93962c, 4), (0x939fe8, 4), (0x93c64c, 14)]:
        print(hex(va), m.memory.bytes_at(va, size).hex(), file=sys.stderr)
    initial, seen, rows = m.regs[:], set(), []
    for ip in (0x04030201, 0x0100007f, 0, 0xffffffff):
        for chain in (0, 1, 255):
            for state in (0, 1):
                for split in (0, 1):
                    for probe in range(7):
                        m.regs[:] = initial
                        case = [ip, chain, state, split, probe]
                        out = trace(m, seen, *case)
                        rows.append((case, ' '.join(map(str, out))))
                        print(*case, *out)
    seen |= {0x5a64ee6, 0x5a64f1d, 0x5a64f22, 0x475b303, CONNECT}
    native(image, {image.fde(a)[0] for a in seen}, seen)
    compare(sys.argv[1], rows)


if __name__ == '__main__':
    main()
