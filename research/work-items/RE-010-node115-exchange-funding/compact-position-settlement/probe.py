"""Interpret the mapper through the first user's settlement return."""
from hashlib import sha256
from itertools import permutations
from pathlib import Path
from unittest.mock import patch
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


class Done(Exception):
    pass


class BadSlot(Exception):
    pass


def run(head, keys, changes=None):
    rows = [(k, int(k == 3), 21+k, [1, 1, -1, -1, 0][k], 1, -2, 3) for k in keys]
    case = ([s.double(1e24)]*5, [1]*5, [], [(100, rows)])
    slots = [s.pos_base(0)+72*((head+i)%5) for i in range(len(keys))]
    seen, result = [], []

    def observe(c, ins):
        m = c.memory
        if ins.va == 0x3914040:
            data = m.bytes_at(s.pos_base(0), 360)
            m.write(s.account(0)+16, 8, head)
            cut = (5-head)*72
            m.put_bytes(s.pos_base(0), data[cut:]+data[:cut])
        if ins.va == 0x4205504:
            i = len(seen)
            key, value = c.regs[x.RAX], c.regs[x.RDX]
            if i < len(keys):
                if (key, value) != (slots[i], slots[i]+8):
                    raise BadSlot(i, key, value)
                assert m.read(key, 8) == keys[i]
            else:
                assert key == 0
            seen.append(key)
        if ins.va == 0x391419f:
            assert len(seen) == len(keys)+1
            base = c.regs[x.RSP]+0xc0
            at, n, total, present = (m.read(base+d, 8) for d in (8, 16, 24, 32))
            assert n == min(4, len(keys)) and present == int(n > 0)
            result.extend([head, len(keys), *keys, n, total, m.read(s.account(0)+72, 8)])
            if present:
                result.extend([m.read(base+40, 8), m.read(base+48, 8)])
                assert m.bytes_at(base+56, 20) == bytes([1])*20
            for j in range(n):
                result.extend(m.read(at+72*j+d, 8) for d in (0, 8, 16, 24, 32))
            for p in slots:
                result.extend(m.read(p+d, 8) for d in (0, 16, 32, 40, 48))
            raise Done
        return step(c, ins)

    with patch.object(s, 'examples', lambda: iter([case])), patch.object(x.Machine, 'step', observe):
        try:
            next(s.interpret(img, changes))
        except Done:
            pass
    assert result
    return result


for head in range(5):
    for n in range(6):
        orders = permutations(range(n)) if n == 4 else [tuple(range(n))]
        for keys in orders:
            print(*run(head, keys))
for va, old, new in [(0x450511b, 72, 64), (0x4505122, 8, 16)]:
    assert img.blob[img.offset(va)] == old
    try:
        run(4, (0, 1, 2, 3), {va: new})
    except BadSlot as exc:
        print("detected", hex(va), exc)
    else:
        raise AssertionError("undetected")
