"""Prove the request state aliases and result transfers at both direct calls."""
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'rpc-return-clock'))
from finish import X, N, require, native, finish, inputs, SP, CALLER

ENTRY = 0x5a6a640
OWNER = N.BUMP - 0x2000
SITES = [
    (0x5a8367f, 0x5a83698, 0x1fa8, 0x1420, 0x2d30, 0x5a83fae,
     (0x5a836ac, 0x5a837ae, 0x5a8376c)),
    (0x5a85a16, 0x5a85a2c, 0x2c0, 0x5c0, 0x1048, 0x5a86464,
     (0x5a86a7c, 0x5a85b0f, 0x5a85aab)),
]


def walk(m, pc, ends, seen):
    for _ in range(140):
        if pc in ends:
            return pc
        seen.add(pc)
        pc = m.step(X.decode(m.read_code, pc))
    raise AssertionError(hex(pc))


def prefix(image, site, seen):
    start, call, offset, out, state, _, _ = site
    m = X.Machine(image)
    m.real = {ENTRY}
    r = m.regs
    r[X.RBX], r[X.RSP] = OWNER-offset, CALLER
    m.memory.write(CALLER, 8, 0x12345678)
    require(walk(m, start, {ENTRY}, seen) == ENTRY, 'call')
    require(r[X.RSI] == OWNER and r[X.RDI] == CALLER+out, 'arguments')
    require(r[X.RBX]+state == OWNER+0xd88, 'alias')
    walk(m, ENTRY, {0x5a6a668}, seen)
    require(r[X.RSP] == SP and m.memory.read(SP+0x78, 8) == CALLER+out, 'stack')
    require(m.memory.read(CALLER-8, 8) == call+5, 'return pc')
    return tuple(m.memory.read(SP+0x14e8+j*8, 8) for j in range(6))


def route(i, args, error, site, saved, seen):
    start, call, offset, out, state, stop, controls = site
    base, dest = OWNER-offset, CALLER+out
    n, record, _ = finish(i, args, error, set(), dest, call+5, saved)
    m = n.m
    mem, r = m.memory, m.regs
    require(r[X.RBX] == base and mem.read(base+state, 1) == 1, 'parent')
    calls = []
    m.calls[0x5a45c10] = lambda machine: calls.append(r[X.RDI]-base)
    if offset == 0x2c0:
        walk(m, 0x5a859ea, {0x5a859fd}, seen)
        require(mem.read(CALLER+0x18, 8) == base+0x1050, 'parent flag')
    mem.put_bytes(CALLER+0x40, b'\xcc'*72)
    ends = {stop, *controls}
    require(walk(m, call+5, ends, seen) == stop, 'route')
    require(mem.bytes_at(CALLER+0x40, 72) == record, 'forward')
    flags = (0x2d38, 0x2d48) if offset == 0x1fa8 else (0x1050,)
    require(all(mem.read(base+a, 1) == 1 for a in flags), 'flags')
    require(calls == ([0x1ef8] if offset == 0x1fa8 else []), 'boundary')
    for (tag, value), expected in zip([(69,1), (68,1), (47,3)], controls):
        mem.write(dest, 1, tag)
        mem.write(base+state, 1, value)
        require(walk(m, call+5, ends, seen) == expected, 'negative edge')
    print(i, error, hex(call), hex(state), hex(stop), calls, *(hex(a) for a in controls))


def main():
    image = X.load_image()
    va, code = image.text_bytes()
    refs = [va+m.start() for m in re.finditer(b'\xe8', code)
            if m.start()+5 <= len(code) and
            va+m.start()+5+struct.unpack_from('<i', code, m.start()+1)[0] == ENTRY]
    require(refs == [site[1] for site in SITES], refs)
    seen = set()
    saves = [prefix(image, s, seen) for s in SITES]
    for i, args, error in inputs(image):
        for site, saved in zip(SITES, saves):
            route(i, args, error, site, saved, seen)
    require(i == 35, 'count')
    require(all(image.fde(a)[0] in (0x5a82670, ENTRY) for a in seen), 'extent')
    native(image, {0x5a82670, ENTRY, 0x5a45c10}, seen)


if __name__ == '__main__':
    main()
