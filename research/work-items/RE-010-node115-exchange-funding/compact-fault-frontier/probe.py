"""Compare live compact storage at the two panic calls without unwinding."""
from pathlib import Path
from unittest.mock import patch
from hashlib import sha256
from itertools import product
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
print("RE-010", v.TARGET)
for va in (0x3914040, 0x4205370, 0x45050e0):
    a, b = img.exact_fde(va)
    print("FDE", hex(a), hex(b), sha256(img.blob[img.offset(a):img.offset(a)+b-a]).hexdigest())

x = s.x
step = x.Machine.step


class Stop(Exception):
    pass


def run(head, timed, fault, index, changes=None):
    # Sorted full keys, repeated oracle indices. The suffix would write if reached.
    keys = [10000*(i+1) + ([4, 4, 2, 3][fault] if i == index else i%2) for i in range(5)]
    rows = [(k, i%2, 50+i, [0, 1, -1, 2][fault] if i == index else 2-i%2*3,
             i, -i, 10+i) for i, k in enumerate(keys)]
    case = ([s.double(0.5)]*5, [20, 30, 1 << 63, s.MAX], [], [(100, rows)])
    base = s.pos_base(0)
    visited, result = [], []

    def observe(c, ins):
        m = c.memory
        if ins.va == 0x3914040:
            for i, k in enumerate(keys):
                m.write(s.RATES+0x88+8*i, 8, k)
            if not timed:
                m.write(s.TIME, 4, 0)
            m.write(s.account(0)+16, 8, head)
            data = m.bytes_at(base, 360)
            cut = (5-head)*72
            m.put_bytes(base, data[cut:]+data[:cut])
        if ins.va in (0x4205504, 0x42059fc):
            slot = base + 72*((head+len(visited))%5)
            assert (c.regs[x.RAX], c.regs[x.RDX]) == (slot, slot+8)
            visited.append(m.read(slot, 8))
        if ins.va in (0x4205da0, 0x4205d89):
            assert visited == keys[:index+1]
            assert m.read(c.regs[x.RSP]+0x50, 8) == timed*index
            if ins.va == 0x4205da0:
                assert (c.regs[x.RDI], c.regs[x.RSI]) == (4, 4)
            result.extend([head, timed, fault, index, int(ins.va == 0x4205d89),
                           visited[-1], m.read(s.account(0)+72, 8)])
            for i in range(5):
                p = base + 72*((head+i)%5)
                result.extend(m.read(p+d, 8) for d in (0, 8, 16, 24, 32, 40, 48))
                result[-6] &= 255
            raise Stop
        return step(c, ins)

    with patch.object(s, 'examples', lambda: iter([case])), patch.object(x.Machine, 'step', observe):
        try:
            next(s.interpret(img, changes))
        except Stop:
            pass
    assert result
    return result


for args in product(range(5), range(2), range(4), range(5)):
    print(*run(*args))

for va, old, new in [(0x420579f, 24, 32), (0x4205757, 8, 16)]:
    assert img.blob[img.offset(va)] == old
    assert run(4, 1, 0, 3) != run(4, 1, 0, 3, {va: new})
    print("detected", hex(va), old, new)
