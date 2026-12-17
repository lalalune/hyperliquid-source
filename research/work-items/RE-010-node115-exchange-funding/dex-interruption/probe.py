"""Static #115 two-row replay. Transfer the settled vector header across evaluators."""
from pathlib import Path
import sys
from unittest.mock import patch

parent = Path(__file__).resolve().parents[1]
sys.path.extend([str(parent), str(parent.parent / 'RE-010-node115-exchange-transitions')])
import settlement as s
import verify as v
from periodic import x, STACK, OWNER, CH, fragment

img = v.elf.load_image(expected=v.TARGET)
print('RE-010', v.TARGET)
for va in (0x2bdf8f0, 0x44770f0, 0x44831a0, 0x635de30):
    print('FDE', *map(hex, img.exact_fde(va)))
slots = img.relative()
assert (slots[0x64e78a8], slots[0x64df4a0]) == (0x44770f0, 0x635de30)
print('slots', [(hex(k), hex(slots[k])) for k in (0x64e78a8, 0x64df4a0)])
run = s.x.Machine.run


class Interrupted(Exception):
    pass


def replay(stop, patches=None):
    m = x.Machine(img, patches)
    mem = m.memory
    mem.reset()
    for k in (0x64e78a8, 0x64df4a0):
        mem.statics[k] = slots[k]
    data = x.HEAP_BASE + 0x1000
    lengths = [data + 24, data + 56]
    events = []
    m.regs[x.RSP] = STACK
    for addr, word in [(STACK+24, OWNER), (OWNER+0x3ac8, data+0x1000),
                       (OWNER+0x7c8, CH), (OWNER+0x3ad0, 2), (OWNER+0x7d0, 2),
                       (STACK+0x300, s.STAMP[0] | s.STAMP[1]<<32), (STACK+0x308, s.STAMP[2])]:
        mem.write(addr, 8, word)
    for i, addr in enumerate(lengths):
        for j, word in enumerate([1, addr-24, 0, 1]):
            mem.write(data+0x1138+i*512+j*8, 8, word)
        mem.write(addr, 8, 2)

    def lengths_now():
        return [mem.read(a, 8) for a in lengths]

    def settle(cpu):
        i, rem = divmod(cpu.regs[x.RSI]-CH, 0x510)
        assert not rem and cpu.regs[x.R8] == STACK+0x1f0
        assert tuple(mem.read(cpu.regs[x.RCX]+4*j, 4) for j in range(3)) == s.STAMP
        events.append(('call', i, lengths_now()))
        header = []

        def observe(inner, entry, *args):
            result = run(inner, entry, *args)
            if entry == 0x44770f0:
                header.extend(inner.memory.read(s.OUT+j, 8) for j in (0, 8, 16))
            return result

        stale = {} if i == stop else None
        with patch.object(s.x.Machine, 'run', observe):
            row = next(s.interpret(img, stale=stale), None)
        if stale is not None:
            assert not header and stale['after'] == 0 and stale['cross'] == 76 and stale['isolated'] == 124
            events.append(('stop', i, stale))
            raise Interrupted
        assert header[2] == 2 and header[1] == s.FLAT
        events.append(('return', header, row[1]))
        for j, word in enumerate(header):
            mem.write(cpu.regs[x.RDI]+8*j, 8, word)

    def release(cpu):
        args = [cpu.regs[r] for r in (x.RDI, x.RSI, x.RDX)]
        events.append(('release', args, lengths_now()))
        assert args == [s.FLAT, 72*events[-2][1][0], 0], 'release size'

    m.slots.update({0x44770f0: settle, 0x635de30: release})
    try:
        fragment(m, 0x2bdfde8, (0x2be01b4,), 1000)
    except Interrupted:
        assert stop < 2
    print('stop', stop, events, 'lengths', lengths_now())
    assert [e[1] for e in events if e[0]=='call'] == list(range(min(2, stop+1)))
    assert [e[2] for e in events if e[0]=='release'] == [[2, 2], [0, 2]][:stop]
    assert lengths_now() == [0]*stop + [2]*(2-stop)


for n in range(3):
    replay(n)
assert img.blob[img.offset(0x2bdfebc)] == 3
try:
    replay(2, {0x2bdfebc: 2})
except AssertionError as exc:
    assert str(exc) == 'release size'
    print('wrong capacity shift detected')
else:
    raise AssertionError('undetected corruption')
