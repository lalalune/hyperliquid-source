"""Stop the serial mapper at the two user fault destinations, before unwinding."""
from pathlib import Path
from unittest.mock import patch
from hashlib import sha256
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settlement as s
import verify as v

img = v.elf.load_image(expected=v.TARGET)
print("RE-010", v.TARGET)
for va in (0x3914040, 0x4205370):
    a, b = img.exact_fde(va)
    print("FDE", hex(a), hex(b), sha256(img.blob[img.offset(a):img.offset(a)+b-a]).hexdigest())
for slot in (0x64df830, 0x64df620):
    print("slot", hex(slot), hex(img.relative()[slot]))

x = s.x
step = x.Machine.step


class Stop(Exception):
    pass


def run(timed, fault, prefix, mode, changes=None):
    # Slot 4 is the first out-of-bounds oracle. Key 10000 aliases oracle zero and follows every fault.
    key = [4, 4, 2, 3][fault]
    positions = [(k, (k+mode)%2, 40+k, 2-k*3, 6, -7, 8) for k in range(prefix)]
    positions += [(key, mode, 71, [0, 1, -1, 2][fault], 1, 2, 3),
                  (10000, 0, 55, 1, 4, 5, 6)]
    users = [(90, [(0, 0, 10, 4, 0, 0, 0)]), (100, positions),
             (110, [(1, 1, 45, 2, 0, 0, 0)])]
    case = ([s.double(0.5)]*6, [20, 30, 1 << 63, s.MAX], [], users)
    visits = []
    out = []

    def observe(c, ins):
        m = c.memory
        if ins.va == 0x3914040:
            m.write(s.RATES+0x80+8+5*8, 8, 10000)
            if not timed:
                m.write(s.TIME, 4, 0)
            # Rotate the second account so the first two positions straddle the end.
            original = m.bytes_at(s.pos_base(1)+72, 72*len(positions))
            m.write(s.account(1)+16, 8, 4)
            m.put_bytes(s.pos_base(1)+288, original[:72])
            m.put_bytes(s.pos_base(1), original[72:])
        if ins.va in (0x391419a, 0x391419f, 0x42057ef):
            visits.append(ins.va)
        if ins.va in (0x4205d91, 0x4205d82):
            assert visits.count(0x391419a) == 2 and visits.count(0x391419f) == 1
            n = m.read(c.regs[x.RSP]+0x50, 8)
            assert n == timed*prefix and visits.count(0x42057ef) == n+timed
            out.extend([timed, fault, prefix, mode, int(ins.va == 0x4205d82),
                        m.read(c.regs[x.RBX]-8, 8) if timed else c.regs[x.R12]])
            for i, (_, rows) in enumerate(users):
                out.append(m.read(s.account(i)+0x48, 8))
                for j in range(len(rows)):
                    addr = s.pos_base(i)+72*(([0, 4, 2][i]+j)%5)
                    out.extend(m.read(addr+d, 8) for d in (16, 32, 40, 48))
            raise Stop
        return step(c, ins)

    with patch.object(s, 'examples', lambda: iter([case])), patch.object(x.Machine, 'step', observe):
        try:
            next(s.interpret(img, changes))
        except Stop:
            pass
    assert out and out[5] == key, out
    return out


for t in range(2):
    for f in range(4):
        for n in range(3):
            for mode in range(2):
                print(*run(t, f, n, mode))

for va, old, new in [(0x420579f, 0x18, 0x20), (0x4205757, 8, 16)]:
    assert img.blob[img.offset(va)] == old
    before = run(1, 0, 2, 0)
    after = run(1, 0, 2, 0, {va: new})
    assert before != after
    print("detected", hex(va), before, after)
