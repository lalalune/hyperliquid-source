"""Follow the user FDE's actual cleanup table and interpret the landing pad."""
from pathlib import Path
from hashlib import sha256
from unittest.mock import patch
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

x = s.x
img = v.elf.load_image(expected=v.TARGET)
print('node115', v.TARGET)
a, end = img.exact_fde(0x4205370)
for start in (0x3914040, a, 0x43bc2f0, 0x43bd550, 0x635de30):
    lo, hi = img.exact_fde(start)
    print('FDE', hex(lo), hex(hi), sha256(img.blob[img.offset(lo):img.offset(lo)+hi-lo]).hexdigest())


def data(p, n):
    return img.blob[img.offset(p):img.offset(p)+n]


def relative(p):
    return p + int.from_bytes(data(p, 4), 'little', signed=True)


f = img.named['.eh_frame']['address'] + 0x5f0290
cie = f+4-int.from_bytes(data(f+4, 4), 'little')
assert data(cie+9, 5) == b'zPLR\0' and data(cie+23, 2) == b'\x1b\x1b'
assert relative(f+8) == a and int.from_bytes(data(f+12, 4), 'little') == end-a
assert data(f+16, 1) == bytes([4])
lsda = relative(f+17)
print('CIE FDE LSDA', data(cie, 32).hex(), data(f, 84).hex(), hex(lsda), data(lsda, 53).hex())
assert data(lsda, 4) == bytes([255, 255, 1, 49])
it = iter(data(lsda+4, 49))


def leb():
    n = 0
    for shift in range(0, 64, 7):
        b = next(it)
        n |= (b & 127) << shift
        if b < 128:
            return n
    raise ValueError


pads = {}
for _ in range(8):
    lo = a+leb()
    hi = lo+leb()
    pad = leb()
    assert leb() == 0
    print('cleanup', hex(lo), hex(hi), hex(a+pad) if pad else '-')
    for site in (0x42057e0, 0x4205d89, 0x4205da0):
        if lo <= site < hi:
            pads[site] = a+pad
assert not list(it) and pads[0x4205d89] == pads[0x4205da0] == 0x4205db4
assert pads[0x42057e0] == 0x4205daa
for stub in range(0x4205da8, 0x4205db4, 2):
    assert data(stub, 2) == bytes([0xeb, 0x4205db4-stub-2])
assert img.relative()[0x64ea690] == 0x43bc2f0 and img.relative()[0x64df4a0] == 0x635de30
step = x.Machine.step


class Done(Exception):
    pass


def run(n, bounds, timed, changes=None):
    rows = [(i, 0, 0, 1, 0, 0, 0) for i in range(n+1)]
    prices = [10]*n + ([] if bounds else [1 << 63])
    case = ([s.double(0.5)]*(n+1), prices, [], [(90, rows)])
    allocated, freed, resumed = [], [], []
    ptr = s.BASE + 0x50000

    def finish(c):
        out, old, _, cap, align, size = c.regs[x.RDI], c.regs[x.RSI], c.regs[x.RDX], c.regs[x.RCX], c.regs[x.R8], c.regs[x.R9]
        assert (old, cap, align, size) == (0, 4, 8, 72)
        allocated.append(cap*size)
        c.memory.write(out, 4, 0)
        c.memory.write(out+8, 8, ptr)

    def release(c):
        assert c.regs[x.RDI] == ptr and c.regs[x.RDX] == 0
        freed.append(c.regs[x.RSI])

    def observe(c, row):
        if row.va == 0x3914040:
            if not timed:
                c.memory.write(s.TIME, 4, 0)
            c.real.add(0x43bc2f0)
            c.calls[0x43bd550] = finish
            c.slots[0x635de30] = release
        if row.va in (0x4205d89, 0x4205da0):
            assert row.va == (0x4205da0 if bounds else 0x4205d89)
            assert c.memory.read(c.regs[x.RSP]+0x50, 8) == n*timed
            c.regs[x.RAX] = 0xfedcba
            return pads[row.va]
        if row.va == 0x4205dd9:
            assert row.target == 0x63f0a50
            resumed.append(c.regs[x.RDI])
            raise Done
        return step(c, row)

    with patch.object(s, 'examples', lambda: iter([case])), patch.object(x.Machine, 'step', observe):
        try:
            next(s.interpret(img, changes))
        except Done:
            pass
    assert resumed == [0xfedcba] and len(allocated) == len(freed) == int(timed and n > 0)
    return [n, bounds, timed, sum(allocated), sum(freed)]


for n in range(5):
    for bounds in range(2):
        for timed in range(2):
            print(*run(n, bounds, timed))
for addr, old, new in [(0x4205dc5, 0x48, 0x50), (0x4205dc9, 3, 2), (0x43bc31e, 72, 64)]:
    assert data(addr, 1) == bytes([old])
    try:
        changed = run(2, 1, 1, {addr: new})
    except AssertionError:
        pass
    else:
        assert changed != run(2, 1, 1)
    print('detected', hex(addr), old, new)
