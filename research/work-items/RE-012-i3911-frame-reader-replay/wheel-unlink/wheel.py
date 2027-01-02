"""Read actual level, links and bitmap from the offline RPC body drop."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "registered-drop"))
from replay import check, pending, v, x, MAX

REMOVE = 0x5ce29a0
WHEEL = x.HEAP_BASE + 0x4000
LEFT = WHEEL + 0x2000
RIGHT = LEFT + 128

def trace(now, tick, shape, occupied=True, patch=None):
    m, entry, driver, before, drops = pending(True, 1, tick, 0, True, patch)
    write, read = m.memory.write, m.memory.read
    link = entry + 16
    write(entry + 32, 8, tick)
    write(driver + 88, 8, WHEEL)
    write(driver + 96, 8, now)
    write(driver + 104, 8, 0)
    write(driver + 112, 8, 0)
    prev = LEFT if shape & 1 else 0
    nxt = RIGHT if shape & 2 else 0
    write(link, 8, prev)
    write(link + 8, 8, nxt)
    if prev:
        write(prev + 8, 8, link)
    if nxt:
        write(nxt, 8, link)
    # Supply a known level from the fixture, independently observe actual dispatch.
    level = min(5, (max(1, (now ^ tick).bit_length()) - 1) // 6)
    for i in range(6):
        write(WHEEL + 0x410*i + 1024, 8, i)
    base = WHEEL + 0x410*level
    index = (tick >> (6*level)) & 63
    slot = base + 16*index
    write(slot, 8, prev or link)
    write(slot + 8, 8, nxt or link)
    mask = (1 << (index ^ 1)) | (int(occupied) << index)
    write(base + 1032, 8, mask)
    visits = []
    step = m.step

    def record(row):
        if row.va == REMOVE:
            if not (m.regs[x.RSI] == link):
                raise AssertionError()
            visits.append(divmod(m.regs[x.RDI] - WHEEL, 0x410))
        return step(row)

    m.step = record
    m.real |= {REMOVE}
    m.run(0x5a462f0, {x.RDI: v.FUT + 0x88})
    if not (drops == [(1, 1)] and before - read(v.HANDLE, 8) == 2):
        raise AssertionError()
    if not (read(entry + 40, 8) == MAX and read(driver + 80, 1) == 0):
        raise AssertionError()
    if not (len(visits) == 1 and visits[0][1] == 0):
        raise AssertionError()
    names = {0: "-", LEFT: "L", RIGHT: "R", link: "X"}
    links = "".join(names[read(addr, 8)] for addr in
                    (slot, slot+8, LEFT+8, RIGHT, link, link+8))
    return visits[0][0], links, read(base + 1032, 8)

if __name__ == "__main__":
    check(REMOVE, "7f1bf0ac13bf0df1287b21da22e231bf1b29ea287ea2182aa5b8433b1fef89d8")
    for line in sys.stdin:
        now, tick, shape, occupied = map(int, line.split())
        print(now, tick, shape, occupied, *trace(now, tick, shape, occupied))
    for site, old, new, shape in [(0x5ce2a32, 0x31, 0x09, 0), (0x5ce29e2, 8, 0, 3),
                                  (0x5ceb055, 43, 42, 0)]:
        from replay import image
        if not (image.blob[image.offset(site)] == old):
            raise AssertionError()
        actual = trace(0, 128, shape, True, {site: new})
        print(hex(site), actual)
        if not (actual != trace(0, 128, shape)):
            raise AssertionError()
