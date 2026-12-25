"""Static #115 two-level profile tree with nonzero parent slots."""
from pathlib import Path
import runpy
import struct

here = Path(__file__).resolve().parent
leaf = runpy.run_path(str(here.parent / 'validator-profile-leaves/compare.py'))
ctx = leaf['ctx']
base = leaf['base']
machine = ctx['oracle'].rig.m
prior = machine.step
transitions = set()


def trace_step(row):
    if row.va == 0x238cc5b:
        # Depth climbed, selected separator, byte offset of its node.
        model = ctx['signing'].model
        transitions.add((machine.regs[model.RSI], machine.regs[model.RAX],
                         machine.regs[model.RDX] - base))
    return prior(row)


def cases():
    # Root, three internal nodes, eighteen leaves. Key numbers are
    # consecutive in traversal order, independent of node allocation.
    pool = bytearray(22 * 640)

    def fill(slot, numbers, parent=0, index=0):
        start = slot * 640
        struct.pack_into('<QHH', pool, start+528, parent, index, len(numbers))
        for i, number in enumerate(numbers):
            struct.pack_into('<Q20s20s', pool, start+48*i, number,
                             bytes([number])*20, bytes([255-number])*20)

    def edge(slot, i, child):
        struct.pack_into('<Q', pool, slot*640+544+8*i, base+640*child)

    fill(0, [36, 72])
    for j in range(3):
        slot = j + 1
        edge(0, j, slot)
        fill(slot, range(j*36+6, j*36+36, 6), base, j)
        for i in range(6):
            child = 4 + 6*j + i
            edge(slot, i, child)
            n = 36*j + 6*i + 1
            fill(child, range(n, n+5), base+slot*640, i)

    for record, snapshot, _, bad in leaf['records'](0, pool, 2, 107):
        yield record, snapshot, 31 if record[0] == 0xa4 else 0, bad


leaf['trace']()
# Reserve the entire input snapshot below simulated allocations.
rig = ctx["oracle"].rig
reset = rig.reset


def reserve():
    reset()
    rig.heap = base + 0x4000


rig.reset = reserve
machine.step = trace_step
ctx['compare'](cases())
print('ascent depth, separator, node offset', sorted(transitions))
assert transitions == {(2, 0, 0), (2, 1, 0)} | {
    (1, i, slot*640) for i in range(5) for slot in range(1, 4)
}
