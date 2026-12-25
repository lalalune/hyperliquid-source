"""RE-005 static profile iterator, all twelve edges in reverse storage order."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
leaf = runpy.run_path(str(here.parent / 'validator-profile-leaves/compare.py'))
ctx, base = leaf['ctx'], leaf['base']
rig = ctx['oracle'].rig
model = ctx['signing'].model
reset, step = rig.reset, rig.m.step
root = 12 * 640
seen = set()


def reserve():
    reset()
    rig.heap = base + 0x4000


def trace(row):
    regs = rig.m.regs
    if row.va == 0x238cc80:
        seen.add((regs[model.RAX], regs[model.R8] - base - root,
                  regs[model.RSI]))
    return step(row)


def cases():
    pool = bytearray(root + 640)

    def fill(offset, keys, parent=0, index=0):
        struct.pack_into('<QHH', pool, offset + 528, parent, index, len(keys))
        for i, n in enumerate(keys):
            struct.pack_into('<Q20s20s', pool, offset + 48*i, n,
                             bytes([n])*20, bytes([255-n])*20)

    fill(root, range(12, 144, 12))
    for i in range(12):
        at = (11-i)*640
        struct.pack_into('<Q', pool, root + 544 + i*8, base + at)
        fill(at, range(12*i+1, 12*i+12), base + root, i)
    for record, snapshot, _, bad in leaf['records'](0, pool, 1, 143):
        record = record[:8] + struct.pack('<Q', base + root) + record[16:]
        # Retain the two invalid pointers, relocate all other controls.
        bad[2:] = [record[:16] + x[16:] for x in bad[2:]]
        yield record, snapshot, 31 if record[0] == 0xa4 else 0, bad


leaf['trace']()
rig.reset = reserve
rig.m.step = trace
ctx['compare'](cases())
print('separator, edge offset, ascent', sorted(seen))
assert seen == {(i, 544 + 8*(i+1), 1) for i in range(11)}
