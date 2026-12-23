"""Follow the second response into the peer refresh warning argument."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'rpc-return-callers'))
from routes import X, N, OWNER, CALLER, SITES, walk, prefix, finish, inputs, require, native
from outer import TABLE, SINK, WRITE, PAD

FMT, STRING = 0x564ad60, 0x4f0df50
PREFIX = b'failed to get new peers, re-using current peers: '
INNER = b'Gossip RPC error: '
SLOTS = {0x64e0990: 0x1629690, 0x64e6e88: FMT, 0x64e0ae8: 0x5c9b830,
         0x64df6f0: WRITE, 0x64df720: PAD}
BASE = OWNER - 0x2c0


def prepare(i, args, error, saved, seen, busy=False):
    image = args[0]
    _, call, _, out, _, stop, controls = SITES[1]
    n, record, _ = finish(i, args, error, set(), CALLER+out, call+5, saved)
    m = n.m
    mem, r = m.memory, m.regs
    walk(m, 0x5a859ea, {0x5a859fd}, seen)
    require(walk(m, call+5, {stop, *controls}, seen) == stop, 'route')
    for slot, target in SLOTS.items():
        require(image.relative()[slot] == target, hex(slot))
        mem.statics[slot] = target
    mem.statics[0x64f01a8] = int(busy)
    mem.statics[0x64f0198] = 0x1234
    count = [0, 1, 2**64-1][i % 3]
    mem.write(BASE+0x268, 8, count)

    def stamp(machine):
        require(r[X.RDI] == CALLER+0xd0, 'time argument')
        mem.put_bytes(r[X.RDI], bytes(range(12)))

    m.slots[SLOTS[0x64e0990]] = stamp
    end = walk(m, stop, {0x5a865e4, 0x5a86b37}, seen)
    require(end == (0x5a86b37 if busy else 0x5a865e4), 'global branch')
    if busy:
        return
    require(mem.bytes_at(CALLER+0x40, 72) == record, 'preserved')
    require((r[X.RDI], r[X.RSI]) == (0x432be2, CALLER+0xd0), 'outer')
    for off, expected in [(0xf0, CALLER+0x140), (0xf8, 0x582a220),
                          (0x100, CALLER+0x380), (0x108, 0x582a1a0),
                          (0x380, CALLER+0x320), (0x320, count),
                          (0x140, 0x44c942), (0x148, CALLER+0x90),
                          (0x90, CALLER+0x40), (0x98, FMT)]:
        require(mem.read(CALLER+off, 8) == expected, hex(off))
    return n


def render(n, expected, seen):
    m = n.m
    mem = m.memory
    m.real |= {FMT, STRING}
    mem.write(TABLE+24, 8, SINK)
    parts = []

    def sink(machine):
        r = machine.regs
        require(r[X.RDI] == N.SRC, 'sink')
        parts.append(mem.bytes_at(r[X.RSI], r[X.RDX]))
        r[X.RAX] = int(len(parts) == fail)

    m.slots[SINK] = sink
    pair = mem.read(CALLER+0xf0, 8)
    for fail in range(4):
        parts.clear()
        m.seen.clear()
        status = m.run(WRITE, {X.RDI:N.SRC, X.RSI:TABLE, X.RDX:mem.read(pair,8),
                               X.RCX:mem.read(pair+8,8)})
        require(status & 255 == int(bool(fail)), 'status')
        require(parts == [PREFIX, INNER, expected][:(fail or 3)], parts)
        require((0x564afea in m.seen) == (fail != 1), 'table arm')
        require((STRING in m.seen) == (fail in (0,3)), 'string')
        seen.update(m.seen)
        if not fail:
            print(b''.join(parts).decode())
    length = CALLER+0x58
    require(mem.read(length, 8) == len(expected), "length")
    mem.write(length, 8, len(expected)-1)
    parts.clear()
    fail = 0
    status = m.run(WRITE, {X.RDI:N.SRC, X.RSI:TABLE, X.RDX:mem.read(pair,8),
                           X.RCX:mem.read(pair+8,8)})
    require(status & 255 == 0 and parts == [PREFIX, INNER, expected[:-1]], "truncation")


def main():
    image = X.load_image()
    seen = set()
    saved = prefix(image, SITES[1], set())
    for i, args, error in inputs(image):
        n = prepare(i, args, error, saved, seen)
        print(i, error, end=' ')
        render(n, args[3], seen)
    require(i == 35, 'count')
    prepare(i, args, error, saved, seen, True)
    for a, size in [(0x432be2,54), (0x44c942,52), (0x4450ac,21), (0x928830,4)]:
        print(hex(a), image.blob[image.offset(a):image.offset(a)+size].hex(), file=sys.stderr)
    for a, target in SLOTS.items():
        print(hex(a), hex(target), file=sys.stderr)
    native(image, {image.fde(a)[0] for a in seen}, seen | {0x5a865e4})


if __name__ == '__main__':
    main()
