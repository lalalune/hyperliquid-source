import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v

x = v.X
image = x.load_image()
TICK = 0x5cead40
INSTALL = 0x5cea7c0


def record(addr):
    lo, hi = image.exact_fde(addr)
    assert lo == addr
    at = image.offset(lo)
    print("FDE", hex(lo), hex(hi), hashlib.sha256(image.blob[at:at+hi-lo]).hexdigest())


class Tick(v.Machine):
    def step(self, row):
        if row.va == 0x5ceae3e:
            assert row.target == INSTALL
            self.out = tuple(self.regs[r] for r in (x.RDI, x.RSI, x.RDX, x.RCX))
            return self.pop()
        return super().step(row)


def replay(tag, sec, ns, base, frac, patch=None):
    m = Tick(image, patch)
    m.real = {0x5c84210}
    driver = v.HANDLE + (0x160 if tag else 0x240)
    write = m.memory.write
    write(v.FUT, 1, tag)
    write(v.FUT + 8, 8, v.HANDLE)
    write(driver + 136, 8, base)
    write(driver + 144, 4, frac)
    m.run(TICK, {x.RDI: v.FUT, x.RSI: sec, x.RDX: ns})
    lock, selected, result, links = m.out
    assert (lock, selected, links) == (driver + 80, driver, v.FUT + 16)
    return result


if __name__ == "__main__":
    for addr in (0x5cf2d30, TICK, 0x5c84210, INSTALL):
        record(addr)
    assert image.relative()[0x64e0858] == 0x5cf2d30
    assert x.decode(Tick(image).read_code, 0x5cf2e46).target == TICK
    for line in sys.stdin:
        args = list(map(int, line.split()))
        print(*args, replay(*args))
    for site, args in [(0x5cead8b, (0,8,1,8,0)), (0x5cead83, (1,8,999000002,8,1)),
                       (0x5ceae1c, (0,2**63-1,0,0,0))]:
        old = image.blob[image.offset(site)]
        a, b = replay(*args), replay(*args, {site: old-1})
        print("control", hex(site), old, old-1, args, a, b)
        assert a != b
