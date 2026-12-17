"""Static differential for the actual #115 mapper -> user -> rate search."""
from pathlib import Path
import sys
from unittest.mock import patch
from struct import pack, unpack
from hashlib import sha256

parent = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(parent))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
print('RE-010', v.TARGET)
for va in (0x3914040, 0x4205370, 0x4551d60):
    a, b = img.exact_fde(va)
    raw = img.blob[img.offset(a):img.offset(a)+b-a]
    print('FDE', hex(a), hex(b), sha256(raw).hexdigest())
rebuilt = bytes.fromhex((parent.parent/'RE-001-node115-foundation-map-search/rebuilt.hex').read_text())
assert raw == rebuilt[18989:18989+len(raw)] and len(raw) == 289
print('existing foundation compact search raw equal', len(raw))
x = s.x
step = x.Machine.step
root = s.BASE + 0x40000
high = ((1<<63)//10000+1)*10000


def asset(i):
    return 20000*i + (high if i >= 32 else 0)


def bits(i):
    if i in (1, 2, 3, 4):
        return {1:1<<63, 2:0x7ff8000000000033, 3:0x7ff0000000000000, 4:0xfff0000000000000}[i]
    return unpack('<Q', pack('<d', (i-31)/65536))[0]


def install(mem, count, head):
    def words(addr, *values):
        for j, value in enumerate(values):
            mem.write(addr+8*j, 8, value)

    def node(addr, indexes):
        mem.write(addr+0xba, 2, len(indexes))
        words(addr+8, *map(asset, indexes))
        words(addr+0x60, *map(bits, indexes))

    if count == 65:
        words(s.RATES, 1<<63, root, 1, count)
        node(root, range(10, 65, 11))
        for child in range(6):
            leaf = root+0x200*(child+1)
            words(root+0xc0+8*child, leaf)
            node(leaf, range(child*11, child*11+10))
            words(leaf, root)
            mem.write(leaf+0xb8, 2, child)
    else:
        words(s.RATES, 64, root, head, count)
        for i in range(count):
            words(root+16*((head+i)%64), asset(i), bits(i))


class Done(Exception):
    pass


def replay(count, head, key, changes=None):
    trace = []
    out = []
    def observe(cpu, ins):
        m = cpu.memory
        if ins.va == 0x3914040:
            cpu.real.add(0x4551d60)
            install(m, count, head)
            m.write(s.pos_base(0), 8, key)
        if ins.va in (0x4551d60, 0x420559d, 0x4205603, 0x420563e, 0x4205787, 0x42057cb):
            trace.append(ins.va)
        if ins.va == 0x391419f:
            base = cpu.regs[x.RSP]+0xc0
            n = m.read(base+16, 8)
            assert n <= 1
            at = m.read(base+8, 8)
            if n:
                assert m.read(at, 8) == key
            out.extend([count, head, key, n, m.read(at+24, 8) if n else 0,
                        m.read(base+24, 8), m.read(s.account(0)+0x48, 8),
                        m.read(s.pos_base(0)+32, 8)])
            raise Done
        return step(cpu, ins)

    with patch.object(x.Machine, 'step', observe):
        try:
            next(s.interpret(img, changes))
        except Done:
            pass
    assert out and (0x4551d60 in trace) == (count < 65)
    return out, trace


for count, head in [(0, 0), (64, 47), (65, 0)]:
    rows = []
    for i in range(count+1):
        for key in (asset(i), asset(i)+10000):
            row, trace = replay(count, head, key)
            assert (0x4205603 in trace) == (i < count and key == asset(i))
            emitted = bool(row[3])
            assert all((va in trace) == emitted for va in (0x420563e, 0x4205787, 0x42057cb))
            if i < count and key == asset(i):
                assert emitted == (i not in (1, 31))
            rows.append(row)
            print(' '.join(map(str, row)))
    print('cases', count, len(rows), 'records', sum(r[3] for r in rows))

for count, head, i, va, old, new in [(64,47,17,0x42055e4,0x43,0x47),
                                    (65,0,0,0x42055a1,0xc0,0xc8),
                                    (65,0,2,0x4205618,0x8b,0x8a)]:
    assert img.blob[img.offset(va)] == old
    expected, _ = replay(count, head, asset(i))
    actual, _ = replay(count, head, asset(i), {va:new})
    assert expected != actual
    print('detected', hex(va), expected, actual)
