"""RE-004 #3913. Interpret the spot quote with the netting packet's data generator."""
import hashlib
import importlib.util
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('net', HERE.parent/'RE-010-node115-netting-fees/quotes.py')
net = importlib.util.module_from_spec(spec)
spec.loader.exec_module(net)
cpu = net.cpu
BODY, BUILDER, RING = 0x3c16680, 0x3c154d0, 0x4561f70
REAL = {net.DISCOUNT, net.REWARD, BUILDER, RING}
SLOTS = {**net.SLOTS, 0x64e9638: BUILDER}
ORDER = net.VOLUME + 0x200


def cases():
    rng = random.Random(BODY)
    for row in net.cases():
        # Independent pricing, settlement, optional multiplier and builder.
        yield (*row[:-1], rng.randrange(2), rng.randrange(3),
               rng.choice([0., .1, .5, 1., 2.]), rng.randrange(2),
               rng.choice([-1, -1, 0, 10, 500, net.MAX]))


def reference(m, case):
    (user, ref, ntl, volume, cross, mode, custom, x, y, tx, ty,
     level, other, factor, discount, keep, multiplier, settle, pricing,
     scale, present, builder) = case
    t, u, r = net.TRACKER, net.USER, net.REF
    mem = m.memory
    mem.reset(0x1200)
    mem.put_bytes(t, bytes(0x1000))
    key, payee = bytes([user])*20, bytes([ref])*20

    def pack(addr, fmt, *values):
        mem.put_bytes(addr, struct.pack('<'+fmt, *values))

    def lookup(machine):
        assert machine.regs[cpu.RDI] == t+0xb0
        address = mem.bytes_at(machine.regs[cpu.RSI], 20)
        machine.regs[cpu.RAX] = {key: u, payee: r}[address]

    m.calls[0x4716f00] = lookup
    pack(t+0x38, 'QQ', net.TIERS, len(net.TIERS_DATA))
    for i, pair in enumerate(net.TIERS_DATA):
        pack(net.TIERS + 16*i, 'dd', *pair)
    pack(t+0x78, 'dddd', x, y, discount, keep)
    pack(u, 'Q', int(custom != 0))
    pack(u+0x18, 'ddd', x, y, level)
    pack(u+0x60, 'ddQd', tx, ty, int(custom == 2), factor)
    pack(u+0xa0, 'QQQQ', 2, net.VOLUME, 0, 1 + int(volume == net.MAX))
    pack(net.VOLUME+8, 'Q', volume)
    pack(net.VOLUME+0x40, 'Q', 1)
    pack(u+0xc4, 'B20s', int(bool(ref)), payee)
    pack(r, 'Q', 1)
    pack(r+0x28, 'd', other)
    if builder >= 0:
        pack(ORDER, 'QQQQ20s', 0, 8, 0, builder, payee)
    pack(net.INPUT, 'QddBB6xQQ20sBB', present, multiplier, scale, settle,
         pricing, ntl, ORDER if builder >= 0 else 0, key, cross, mode)
    out = net.OUTPUT
    m.run(BODY, {cpu.RDI: out, cpu.RSI: t, cpu.RDX: net.INPUT})
    has = mem.read(out, 8)
    assert has in (0, 1)
    if has:
        assert ref and mem.bytes_at(out+16, 20) == payee
    reward = mem.read(out+8, 8) if has else 0
    cap = mem.read(out+0x28, 8)
    paid = -1
    if cap != 1 << 63:
        assert cap == 0 and mem.read(out+0x38, 8) == 0
        assert mem.bytes_at(out+0x48, 20) == payee
        paid = mem.read(out+0x40, 8)
    return (*struct.unpack('<QQQqq', mem.bytes_at(out+0x60, 40)), has, reward, paid)


def main():
    img = cpu.load_image(expected=net.SHA)
    reloc = img.relative()
    for slot, dest in SLOTS.items():
        assert reloc[slot] == dest

    def machine(patch=None):
        m = cpu.Machine(img, patch or {})
        m.real = REAL
        m.memory.statics.update(SLOTS)
        m.slots[0x4524e40] = lambda m: None
        return m

    m = machine()
    data = list(cases())
    rows = [reference(m, case) for case in data]
    print('node #115', net.SHA, len(rows), 'quotes', m.steps, 'steps')
    for va in [BODY, *sorted(REAL)]:
        code = cpu.decode_range(img, *img.exact_fde(va))
        print(hex(va), sum(i.va in m.seen for i in code), 'of', len(code))
    for va, old, new in [(0x3c16764, 0x20, 0x18), (0x3c16792, 0x68, 0x60),
                         (0x3c1682a, 0x5f, 0x5d), (0x3c16923, 0x5f, 0x5d),
                         (0x3c1696a, 0x5e, 0x59), (0x3c16a8c, 0x5c, 0x58),
                         (0x3c16aeb, 0x5e, 0x59), (0x3c16b87, 0x5e, 0x59)]:
        assert img.blob[img.offset(va)] == old
        bad = machine({va: new})
        for i, (case, expected) in enumerate(zip(data, rows)):
            if reference(bad, case) != expected:
                print('detected', hex(va), 'on case', i)
                break
        else:
            raise ValueError(hex(va))

    blob = ''.join(' '.join(map(str, x+y))+'\n' for x,y in zip(data,rows)).encode()
    print(hashlib.sha256(blob).hexdigest(), 'fixtures.tsv')
    if sys.argv[1:] == ['--write']:
        (HERE/'fixtures.tsv').write_bytes(blob)
    assert (HERE/'fixtures.tsv').read_bytes() == blob


if __name__ == '__main__':
    main()
