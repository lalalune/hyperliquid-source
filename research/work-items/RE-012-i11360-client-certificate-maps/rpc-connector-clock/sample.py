"""Interpret both clock wrappers and Duration conversion on outbound setup."""
from pathlib import Path
import sys
import struct

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-peer-handoff'))
from handoff import (X, DIAL, SHARED, ENTRY, CLOCK, POP, machine, setup, refill,
                     shuffle, handoff, advance, require, compare, native)

NOW, CONVERT, CTX, FALLBACK = 0x5c842e0, 0x15ed960, 0x5cf2b50, 0x5cf1ee0
READY = 0x5a64e07
SLOTS = {0x64e0f70: CONVERT, 0x64e0848: CTX, 0x64e1438: FALLBACK}
LIMIT = 2**63-1
NS = 10**9
CONFIG = SHARED+4096


def prepare():
    image = X.load_image()
    m = machine(image)
    m.real |= {ENTRY, NOW, CONVERT}
    rel = image.relative()
    for slot, target in SLOTS.items():
        require(rel[slot] == target, 'slot')
        print(hex(slot), hex(target), file=sys.stderr)
    m.memory.statics.update(SLOTS)
    return image, m


def sample(m, seen, state, second, nano, tag, sentinel, override=None):
    mem, r = m.memory, m.regs
    setup(m, 8, 7, [17, 23, 41], [0, 0, 1 << 63, 0])
    refill(m, set())
    require(shuffle(m, set()) == POP, 'selection')
    result = handoff(m, set(), 1, state, 0, 0, 0)
    sp = r[X.RSP]
    if override is not None:
        mem.put_bytes(DIAL+0xf88, struct.pack('<d', override))
    samples = [(2, 333), (second, nano)]

    def clock(vm):
        require(r[X.RDI] == 1, 'clock ID')
        sec, ns = samples.pop(0)
        mem.put_bytes(r[X.RSI], struct.pack('<QQ', sec, ns))
        r[X.RAX] = 0

    def context(vm):
        require(r[X.RDI] == 0x64b8148, 'source location')
        r[X.RAX], r[X.RDX] = tag, CONFIG
        vm.keep_rdx = True
        for bit, offset in enumerate((0x240, 0x160)):
            mem.write(CONFIG+offset+0x90, 4, NS if sentinel or bit != tag else NS-1)

    m.slots[mem.statics[0x64e1248]] = clock
    m.slots[CTX] = context
    advance(m, CLOCK, {0x5a64d23}, seen)
    duration = [r[X.RAX], r[X.RDX] & 0xffffffff]
    pc = advance(m, 0x5a64d23, {READY, 0x5a64d93, 0x5a6561c, 0x5c84310}, seen)
    require(not samples and mem.read(DIAL+0xf91, 1) == 0, 'sampling')
    require(mem.bytes_at(sp+0xfa0, 0x4e0) == mem.bytes_at(sp+0x1a68, 0x4e0), 'copy')
    require(mem.read(sp+0xfa0+0x170, 4) == result[1], 'peer')
    out = [mem.read(DIAL+0xa10, 8), mem.read(DIAL+0xa18, 4), *duration]
    if pc == READY:
        require(mem.read(sp+0x970, 8) == CONFIG, 'runtime')
        return out + [mem.read(sp+0x968, 8), mem.read(sp+0x978, 8),
                      mem.read(sp+0x9c8, 8), mem.read(sp+0x9d0, 4)]
    if pc == 0x5a64d93:
        require((r[X.RDI], r[X.RSI]) == (sp+0x968, 0), 'fallback args')
        return out + ['fallback']
    return out + ['context' if pc == 0x5a6561c else 'invalid']


def main():
    image, m = prepare()
    initial, seen, rows = m.regs[:], set(), []
    for state, seconds in [(0, 5), (1, 60)]:
        for override in (None, 5.25, 5.9999999996, 2.0**63):
            for second in (3, LIMIT-seconds, LIMIT-seconds+1):
                for nano in (0, 749999999, 750000000, NS-1, NS):
                    for tag in (0, 1):
                        for sentinel in (0, 1):
                            m.regs[:] = initial
                            case = [state, second, nano, tag, sentinel]
                            out = sample(m, seen, *case, override)
                            args = [*case, override if override is not None else '-']
                            print(*args, *out)
                            rows.append((args, ' '.join(map(str, out))))
    native(image, {image.fde(a)[0] for a in seen}, seen | {READY, 0x5a64d93, 0x5a6561c, 0x5c84310})
    compare(sys.argv[1], rows)


if __name__ == '__main__':
    main()
