"""Follow the expiry queue threshold into the driver's notification call."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-connector-expiry'))
from expiry import X, CONFIG, start, expire, require, native, compare


class Report(Exception):
    pass


def run(m, seen, length, first, drain, retry):
    mem, r = m.memory, m.regs
    script = iter((first, drain, retry, 8, 8))
    events = []
    driver = CONFIG+0x240

    def io(write):
        def call(vm):
            rc = next(script)
            require(r[X.RDX] == 8, 'size')
            buf = r[X.RSI]
            events.append(f'{"w" if write else "r"}{r[X.RDI]}={mem.read(buf,8)}')
            if not write and rc > 0:
                mem.write(buf, 8, 23)
            if rc < 0:
                mem.write(CONFIG+0x380, 4, -rc)
            def location(cpu):
                r[X.RAX] = CONFIG+0x380
            m.slots[0x64dffc8] = location
            r[X.RAX] = rc if rc >= 0 else (1<<64)-1
        return call

    def report(vm):
        require(r[X.RSI] == 25, 'report')
        raise Report(mem.read(r[X.RDX], 8))

    for slot, hook in ((0x64dffc0, io(True)), (0x64e2310, io(False)), (0x64df6a0, report)):
        mem.statics[slot] = slot
        m.slots[slot] = hook
    m.real |= {0x475aea0, 0x475ade0, 0x475af80}
    visited = set()
    try:
        # Successful epoll removal, fd 37, synthetic wake descriptor 0.
        out = expire(m, visited, 0, -1, 0, 37, length, 0, 0)
        require(out[0] == '0x5a67157', 'expiry')
        error = 0
    except Report as e:
        error = e.args[0]
        require(0x59647e1 in visited, 'report site')
    seen.update(a for a in visited if 0x475ade0 <= a < 0x475b000 or 0x5964710 <= a < 0x5964891)
    return ['/'.join(events) or '-', error, int(0x4ee5380 in visited),
            mem.read(driver,8), mem.read(driver+8,1)]


if __name__ == '__main__':
    image, m = start()
    initial, seen, rows = m.regs[:], set(), []
    cases = [(15, -e, 8, 8) for e in range(1,124)]
    cases += [(15, -11, -e, 8) for e in range(1,124)]
    cases += [(15, -11, drain, retry) for drain in (0,1,8,-11)
              for retry in (0,1,8,-4,-11)]
    cases += [(n, rc, 8, 8) for n in (14,15,16) for rc in (0,1,8,-9)]
    for case in sorted(set(cases)):
        m.regs[:] = initial
        out = run(m, seen, *case)
        print(*case, *out)
        rows.append((case, ' '.join(map(str, out))))
    for va, size in ((0x7e01a4,16),(0x7e01b4,488)):
        offset = image.offset(va)
        print(hex(va), image.blob[offset:offset+size].hex(), file=sys.stderr)
    native(image, {image.fde(a)[0] for a in seen}, seen)
    compare(sys.argv[1], rows)
