"""Track key and value addresses returned to settlement by the #115 iterator."""
from hashlib import sha256
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
print("RE-010", v.TARGET)
for va in (0x3914040, 0x4205370, 0x45050e0):
    a, b = img.exact_fde(va)
    raw = img.blob[img.offset(a):img.offset(a)+b-a]
    print("FDE", hex(a), hex(b), sha256(raw).hexdigest())
print("target", raw.hex())
x = s.x
step = x.Machine.step


def key(i):
    return 10000*i + (((1 << 63)//10000+1)*10000 if i >= 35 else 0)


class Done(Exception):
    pass


class WrongSlot(Exception):
    pass


def run(n, start, patch_bytes=None):
    addresses, seen, output = [], [], []
    depth = 1 if n == 65 else 2
    active = range(start, min(n, start+4))
    root = s.BASE+0x40000
    nodes = iter(range(root, root+0x8000, 0x400))

    def install(m, height, parent=0, edge=0):
        node = next(nodes)
        count = 1 if height == 2 else 10 if not height and depth == 1 else 5
        m.write(node+0x2c0, 8, parent)
        m.write(node+0x320, 2, edge)
        m.write(node+0x322, 2, count)
        for j in range(count+1):
            if height:
                child = install(m, height-1, node, j)
                m.write(node+0x328+8*j, 8, child)
            if j < count:
                i = len(addresses)
                k, p = node+0x2c8+j*8, node+j*64
                addresses.append((k, p))
                m.write(k, 8, key(i))
                for d, value in enumerate([i%2, 200+i, i-37, i, -i, 9, 0, 0]):
                    m.write(p+8*d, 8, value)
        return node

    def observe(c, ins):
        m = c.memory
        if ins.va == 0x3914040:
            assert install(m, depth) == root and len(addresses) == n
            for j, value in enumerate([1 << 63, root, depth, n, n-1]):
                m.write(s.account(0)+8*j, 8, value)
            rates = s.RATES+0x80
            m.write(rates+0xba, 2, len(active))
            m.write(s.RATES+24, 8, len(active))
            for j, i in enumerate(active):
                m.write(rates+8+8*j, 8, key(i))
                m.write(rates+0x60+8*j, 8, s.double(0.25))
        if ins.va == 0x4205504:
            i = len(seen)
            pair = c.regs[x.RAX], c.regs[x.RDX]
            if (i < n and pair != addresses[i]) or (i == n and pair[0]):
                raise WrongSlot(i, pair)
            seen.append(i)
        if ins.va == 0x391419f:
            assert len(seen) == n+1
            base = c.regs[x.RSP]+0xc0
            at = m.read(base+8, 8)
            count = m.read(base+16, 8)
            assert count == len(active) - int(37 in active)
            output.extend([n, start, count, m.read(base+24, 8), m.read(s.account(0)+0x48, 8)])
            for j in range(count):
                output.extend(m.read(at+72*j+d, 8) for d in (0, 8, 16, 32))
            for i, (_, p) in enumerate(addresses):
                state = [m.read(p+d, 8) for d in (8, 24, 32, 40)]
                if i in active:
                    output.extend(state)
                else:
                    assert state == [200+i, i, (-i)%(1<<64), 9]
            raise Done
        return step(c, ins)

    with patch.object(x.Machine, "step", observe):
        try:
            next(s.interpret(img, patch_bytes))
        except Done:
            pass
    assert output
    return output


for n in (65, 71):
    for start in range(0, n, 4):
        print(*run(n, start))
for va, old, new in [(0x4505231, 0x30, 0x28), (0x45052ee, 6, 5)]:
    assert img.blob[img.offset(va)] == old
    try:
        run(71, 32, {va: new})
    except WrongSlot as err:
        print("detected", hex(va), err)
    else:
        raise AssertionError("undetected")
