"""Evaluate the amount caller with both third-context calls connected."""
from collections import Counter
from pathlib import Path
import runpy
import vault_amount_helper115 as v
import bole_user_reply115 as addr

here = Path(__file__).resolve().parent
conv = runpy.run_path(str(here.parent / "extra-conversion/replay.py"))
base = conv["base"]
base["window"](v.FEE, 0x44a97af, v.FEE, 0x44a97af)
for start, end in [(addr.USERS, addr.USERS_END), (addr.USER_SEARCH, 0x455544d)]:
    base["window"](start, end, start, end)
if not (base["rel"][v.SLOT_MAP3][:2] == (8, addr.USERS)):
    raise AssertionError()
if not (base["rel"][addr.SLOT_ONCE][:2] == (8, 0x5c87d50)):
    raise AssertionError()
print(hex(v.SLOT_MAP3), hex(addr.USERS), hex(addr.SLOT_ONCE), hex(0x5c87d50))


class Joined(v.Harness):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        m = self.machine
        del m.calls[v.EXTRA]
        m.real |= {addr.USERS, addr.USER_SEARCH}
        m.slots[addr.SLOT_MEMCMP] = self.compare
        m.slots[addr.SLOT_ONCE] = self.initialize

    def compare(self, m):
        if not (m.regs[v.RDX] == 20):
            raise AssertionError()
        a, b = [m.memory.bytes_at(m.regs[r], 20) for r in (v.RDI, v.RSI)]
        m.regs[v.RAX] = ((a > b) - (a < b)) & 0xffffffff

    def initialize(self, m):
        if not (m.regs[v.RDI] == addr.LAZY_STATE):
            raise AssertionError()
        self.log.append(("once",))
        for off, _, val in addr.DEFAULT_WRITES:
            m.memory.statics[addr.LAZY+off] = val
        m.memory.statics[addr.LAZY_STATE] = 0

    def fresh(self, case):
        super().fresh(case)
        conv["connect"](self.machine)
        mode, a, b, x, y = self.params
        mem = self.machine.memory
        mem.statics[v.SLOT_MAP3] = addr.USERS
        for slot in [addr.SLOT_MEMCMP, addr.SLOT_ONCE]:
            mem.statics[slot] = slot
        mem.statics[addr.LAZY_STATE] = 0 if mode & 4 else 3
        if mode & 4:
            for off, _, val in addr.DEFAULT_WRITES:
                mem.statics[addr.LAZY+off] = val
        else:
            mem.statics[addr.LAZY] = addr.LAZY_INIT
        root = v.HEAP_BASE+0xe000
        if mode & 2:
            header, key, row = [1, root, 0, 1], root, root+24
        else:
            header, key, row = [v.NICHE, root, 0, 1], root+0x270, root+8
            mem.write(root+0x34e, 2, 1)
        mem.put_bytes(key, case.key[:-1]+bytes([case.key[-1] ^ (mode & 1)]))
        for i, word in enumerate(header):
            mem.write(v.OBJ3+0x88+8*i, 8, word)
        conv["store"](mem, row, root+0x800, a, 32, 3, x, 0)
        conv["store"](mem, v.OBJ3+0x58, root+0x1000, b, 176, 15, y, 0)
        return bytes(mem.heap[:v.USED])


top, hi, scale = 2**64-1, 2**63-1, 10**14
inputs, expected = [], []
counts = Counter()
h = Joined(conv["image"])
mutants = {pc: Joined(conv["image"], {pc: byte})
           for pc, byte in [(0x44a9691, 0x74), (0x44a96ac, 3)]}
changed = Counter()
for mode in range(8):
    for a in range(4):
        for b in range(4):
            for x, y, cell, held in [(1, scale, 0, 99), (1, scale-1, 0, 99),
                                      (top, top, 0, 99), (top, scale, hi, 1),
                                      (top, scale, hi+1, 100), (101, scale, hi, 0),
                                      (top, scale+1, 12, top), (99, scale, 0, 1)]:
                h.params = mode, a, b, x, y
                ring = v.Store("deque", [(0, held)], 1, 0)
                c = v.Case("joined", bytes(range(20)), cell, 0, 0, ring, ring, 0,
                           v.Store("tree"), 0, 0, 0)
                h.machine.seen.clear()
                outcome, log = h.run(c)
                if not (outcome[0] == "ret"):
                    raise AssertionError()
                if mode < 2:
                    for pc, mutant in mutants.items():
                        mutant.params = h.params
                        wrong, _ = mutant.run(c)
                        if not (wrong[0] == "ret"):
                            raise AssertionError()
                        changed[hex(pc)] += int(wrong != outcome)
                if not (log.count(("once",)) == int(mode < 4)):
                    raise AssertionError()
                seen = h.machine.seen
                if not (addr.USERS in seen):
                    raise AssertionError()
                if not ((v.EXTRA in seen) == (mode % 2 == a % 2 == 0)):
                    raise AssertionError()
                reason = next((hex(pc) for pc in [0x3694a0f, 0x3694b75, 0x3694b8f]
                               if pc in seen), "skip")
                events = "-" + "".join({0x6487460:"U", 0x648ba50:"S"}[e[1]]
                                       for e in log if e[0] == "overflow")
                inputs.append(" ".join(map(str, (*h.params, cell, held)))+"\n")
                expected.append(f"{v.signed(outcome[1])} {events}")
                if not counts[reason, events]:
                    print(inputs[-1].strip(), reason, expected[-1], log)
                counts[reason, events] += 1
print(sorted(counts.items()))
print("changed totals of 256", sorted(changed.items()))
if not (len(changed) == 2 and min(changed.values()) > 0):
    raise AssertionError()
build = conv["builds"]["builds"]
build.__globals__["here"] = here
build(base["src"], inputs, expected)
