"""Offline connector cancellation after pending registration."""
from pathlib import Path
from itertools import product
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-connector-repoll'))
from repoll import (X, DIAL, OWNER, REGISTER, READY, TIMER, start, outcome,
                    advance, require, native, compare)
from outcome import CONFIG


def expire(m, seen, state, rc, flag, fd, length, error, tag):
    mem, r = m.memory, m.regs
    require(outcome(m, set(), state, rc, 115)[3] == 'register', 'register')
    token, queue = CONFIG+0x400, CONFIG+0x500
    def registered(vm):
        for i, v in enumerate((tag, CONFIG, token)):
            mem.write(r[X.RDI]+8*i, 8, v)

    m.stub(registered)
    advance(m, REGISTER+5, {READY}, seen)
    m.stub(lambda vm: mem.write(r[X.RDI]+9, 1, 3))
    advance(m, READY+6, {TIMER}, seen)
    seen.update((REGISTER, READY, TIMER))
    require(r[X.RSI] == DIAL+0xa20, 'timer')
    m.stub(lambda vm: r.__setitem__(X.RAX, flag))
    def copy(vm):
        dst, src, n = r[X.RDI], r[X.RSI], r[X.RDX]
        require(n in (0x90, 0x98), 'size')
        mem.put_bytes(dst, mem.bytes_at(src, n))
        r[X.RAX] = dst

    m.slots[0x64df508] = copy
    m.real |= {0x5a3ef40, 0x5a55a90, 0x5a52490, 0x5a5be00}
    owner = OWNER+0x90
    require(mem.read(owner+24, 4) == 37, 'fd')
    mem.write(owner+24, 4, fd)
    driver = CONFIG+(0x160 if tag else 0x240)
    for offset, val in ((0, length), (8, 0), (16, 32), (24, queue), (32, length),
                        (64, 71+tag)):
        mem.write(driver+offset, 8, val)
    mem.write(queue+8*length, 8, 0)
    mem.write(CONFIG, 8, 10)
    mem.write(token, 8, 3)
    events = []
    def ctl(vm):
        events.append('del'+','.join(str(r[i]) for i in (X.RDI,X.RSI,X.RDX,X.RCX)))
        r[X.RAX] = 0xffffffff if error else 0

    def location(vm):
        r[X.RAX] = CONFIG+0x380
        mem.write(r[X.RAX], 4, error)

    def close(vm):
        events.append('close'+str(r[X.RDI]))
        r[X.RAX] = 0

    def wake(vm):
        require(r[X.RDI] == driver+68, 'wake')
        events.append('wake')
        r[X.RAX] = 0

    for slot, hook in ((0x64e12c0, ctl), (0x64dffc8, location), (0x64dfe78, close),
                       (0x64dfe30, lambda vm: events.append('release')),
                       (0x64dfe40, lambda vm: events.append('timer'))):
        mem.statics[slot] = slot
        m.slots[slot] = hook
    m.real |= {0x4ee5320, 0x5964710, 0x5a518e0, 0x4e509c0}
    m.calls[0x475aea0] = wake
    ends = {0x5a67157, 0x5a86a90}
    stop = advance(m, TIMER+6, ends | {0x4ee5368}, seen)
    packed = 0
    if stop == 0x4ee5368:
        packed = r[X.RAX]
        stop = advance(m, stop, ends, seen)
    seen.add(stop)
    require(mem.read(driver+8,1) == 0, 'unlocked')
    return [hex(stop), '/'.join(events) or '-', packed, mem.read(owner+24,4),
            mem.read(driver,8), mem.read(driver+32,8), mem.read(token,8),
            int(mem.read(queue+8*length,8)==token), mem.read(CONFIG,8)]


if __name__ == '__main__':
    image, m = start()
    initial, seen, rows = m.regs[:], set(), []
    for case in product((0,1), (-1,0), (0,1), (37,0xffffffff),
                                     (0,14,15,16), (0,9), (0,1)):
        m.regs[:] = initial
        out = expire(m, seen, *case)
        rows.append((case, ' '.join(map(str, out))))
        print(*case, *out)
    a = image.offset(0x9393c0)
    print('0x9393c0', image.blob[a:a+16].hex(), file=sys.stderr)
    native(image, {image.fde(a)[0] for a in seen}, seen)
    compare(sys.argv[1], rows)
