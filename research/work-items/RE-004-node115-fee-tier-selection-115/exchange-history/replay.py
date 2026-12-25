"""Interpret the aggregate part of the daily driver with its real date and volume readers."""
import hashlib
import runpy
from pathlib import Path

shape = runpy.run_path("research/work-items/RE-004-i3913-volume-writer-window-shapes/verify.py")
x = shape["x"]
blob = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(blob).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = x.Image(blob)
print("# node115", sha)
for a, b in [(0x54c7b10, 0x54c870b), (0x5b012a0, 0x5b01591), (0x5b015a0, 0x5b01891),
             (0x16290d0, 0x16292fc), (0x57f8750, 0x57f8890)]:
    assert image.exact_fde(a) == (a, b)
    print("# FDE", hex(a), hex(b))
got = image.relative()
assert [got[k] for k in (0x64e0aa0, 0x64e4ea8, 0x64df770)] == [0x16290d0, 0x4524e40, 0x1680bd0]
for va, n in [(0x54c7cdb, 10), (0x54c7d63, 10), (0x54c7dff, 8),
              (0x5b013c0, 5), (0x5b014cd, 5), (0x5b016c0, 5), (0x5b017cd, 5)]:
    start = image.offset(va)
    print("# bytes", hex(va), blob[start:start+n].hex())
MAX = 2**64 - 1
base, dex = x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x2000

class DateFailure(Exception):
    pass

def run(today, mode, double, venues, patches=None):
    m = x.Machine(image, patches)
    mem = m.memory
    mem.reset()
    heap = shape["Heap"](mem)
    mem.statics.update({k: got[k] for k in (0x64e0aa0, 0x64e4ea8, 0x64df770)})
    m.real = {0x16290d0, 0x5b012a0, 0x5b015a0, 0x57f8750}
    events = []
    calls = []
    def carry(machine):
        assert machine.regs[x.RDI] == 0 and machine.regs[x.RSI] == 0x6493948
        events.append(pc)
    def panic(machine):
        raise DateFailure()
    m.slots = {0x4524e40: carry, 0x1680bd0: panic}
    mem.write(base + 0x884, 1, double)
    mem.write(base + 0xb9a, 1, mode)
    mem.write(base + 0x7c8, 8, dex)
    mem.write(base + 0x7d0, 8, len(venues)-1)
    for j, (word, kind, rows) in enumerate(venues):
        at = base + 0x550
        if j:
            addr = dex + (j-1)*0x510
            mem.write(addr + 0x50, 8, word)
            at = addr + 0x2f8
        if kind == "T":
            shape["put_tree"](mem, heap, at, rows, [6, 6])
        else:
            shape["put_deque"](mem, heap, at, rows, 16, 14)
    m.regs[x.R15], m.regs[x.RBP], m.regs[x.RSP] = base, today, x.STACK_TOP - 0x200
    pc = 0x54c7cce
    try:
        for _ in range(200000):
            if pc in (0x5b012a0, 0x5b015a0):
                assert m.regs[x.RSI] == today and m.regs[x.RDX] == 14
                calls.append(m.regs[x.RDI] - base)
            if pc == 0x54c7e07:
                if not patches:
                    print("# reader bases relative to exchange", *map(hex, calls))
                return mem.read(x.STACK_TOP-0x200+0x98, 8), events
            if pc == 0x54c7d58:
                # Register BT is absent from the shared decoder. Only CF is live.
                assert m.read_code(pc+4, 2) == bytes.fromhex("732c")
                assert m.read_code(pc, 4) == bytes.fromhex("490fa3c4")
                m.cf = bool((m.regs[x.R12] >> (m.regs[x.RAX] & 63)) & 1)
                pc += 4
                continue
            pc = m.step(x.decode(m.read_code, pc))
    except DateFailure:
        assert pc == 0x5b0158b
        return "date", events
    raise AssertionError("step limit")

jan = 0xfc8011
def venue(word, kind, a, b):
    rows = [(0xfc76df - 16*k, v, MAX) for k, v in [(14, 83), (13, b), (0, a)]]
    if kind == "T":
        rows.extend((0xfc76df - 16*k, k, MAX) for k in range(2, 12))
    return word, kind, sorted(rows)

s = venue(0, "R", 11, 7)
t = venue(108, "T", 3, 5)
skip = venue(1, "R", MAX, 1)
limit = venue(109, "T", MAX, 2)
for name, today, mode, double, venues in [
    ("ring", jan, 2, 0, [s]),
    ("tree", jan, 0, 1, [t]),
    ("filter", jan, 2, 1, [s, skip, t, venue(109, "R", 4, 2)]),
    ("all", jan, 0, 1, [s, skip, t]),
    ("carry", jan, 2, 1, [limit, limit, s]),
    ("mask", jan, 2, 0, [s, venue(0, "R", 8, 9), venue(60, "R", 12, 13), skip]),
    ("double_only", jan, 2, 1, [venue(0, "R", 1<<63, 0)]),
    ("empty_min", 0x8000201a, 2, 1, [(0, "R", [])]),
]:
    result, events = run(today, mode, double, venues)
    encoded = ["%d:%s:" % (word, kind) + ",".join(f"{day}/{a}/{b}" for day, a, b in rows)
               for word, kind, rows in venues]
    print(name, today, mode, double, result, len(events), *encoded)
    print("# reporter calls", *map(hex, events))
assert image.blob[image.offset(0x5b014d1)] == 8
mutated = run(jan, 2, 0, [s], {0x5b014d1: 16})
assert mutated == (MAX, [0x5b01514])
print("# corrupted ring", mutated)
print("# lane displacement mutation detected")
