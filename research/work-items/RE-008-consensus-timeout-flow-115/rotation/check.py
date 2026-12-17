"""Replay #115 outer poll through the selector, TLS start and event mapping."""

import node115_consensus_timeout_flow as f
from node115_consensus_timeout_flow import ROOT_AT as root, RAX, RDI, RSI, RSP

tls = f.TLS_BASE - 0x1130
mask = root + 0x1ac8
word = (1 << 32) - 1


def state(total):
    # Fix y=1 and invert the two xor-shifts to hit an exact bucket edge.
    x = ((total - 1) & word) ^ 1
    for n in (7, 14, 28):
        x ^= x >> n
    return (x ^ (x << 17)) & word, 1


class Done(Exception):
    pass


class Trace(f.FlowRun):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        m = self.machine
        # Remove the parent's constant start. Follow both calls in the ELF.
        del m.calls[f.SELECT_START]
        m.real |= {f.SELECT_START, 0x5cf32b0}
        for slot in (0x64c6730, 0x64e0520):
            self.memory.statics[slot] = image.relative()[slot]
        m.slots[0x5cf3b90] = self.wake
        m.intercepts.update({f.OUTER: self.init, 0x2cdcafa: self.start,
                             0x2cdcbae: self.arm, 0x2af7c45: self.tag,
                             0x2af7ef6: self.event})
        self.table = f.jump_targets(image, 0x60bec4, 9)
        assert self.table[5:7] == (0x2cdcd41, 0x2cdcd7d)

    def wake(self, m):
        self.wakes += 1

    def init(self, m, row):
        if self.initial is not None:
            for off, val in zip((0x38, 0x3c, 0x40, 0x44, 0x48), (1, *self.initial, self.budget, 1)):
                self.memory.write(tls + off, 4, val)

    def poll_boundary(self, m, row):
        assert self.memory.read(root + 0x19a8, 8) == root + 0x1728
        assert self.memory.read(root + 0x19b0, 8) == root + 0x1748
        assert m.regs[RSI] == root + 0x1ab8
        assert self.memory.read(root + 0x1ab8, 8) == mask
        assert self.memory.read(root + 0x1ac0, 8) == root + 0x19a8
        if self.initial is not None:
            assert self.memory.read(mask, 2) == 0
            assert all(self.memory.read(root + off, 1) == 1 for off in (0x1740, 0x1760))
            if self.bits:
                self.memory.write(mask, 2, self.bits)

    def start(self, m, row):
        self.starts.append(m.regs[RAX])

    def arm(self, m, row):
        self.arms.append(self.table.index(m.regs[f.RCX]))

    def poll(self, m):
        i = (f.TIMER_AT, f.TIMER_AT + 0x100).index(m.regs[RDI])
        self.polls.append(5 + i)
        m.regs[RAX] = self.replies[i]

    def tag(self, m, row):
        self.output = self.memory.read(m.regs[RSP] + 0xb0, 8) - f.SENTINEL

    def event(self, m, row):
        self.mapped = self.memory.read(m.regs[RSP] + 0x260, 8) - f.SENTINEL
        raise Done

    def trace(self, seed, replies=(0, 0), bits=0x19f, budget=0):
        self.wakes, self.budget = 0, budget
        self.initial, self.replies, self.bits = seed, replies, bits
        self.starts, self.arms, self.polls = [], [], []
        self.mapped = self.output = None
        try:
            if seed is None:
                result = self.machine.run(f.OUTER, {RDI: root, RSI: f.ROOT_CONTEXT}) & 255
            else:
                result = self.run(f.default_case(fresh=True, lookup_match=True))[0]
            assert result == 1 and self.memory.read(root + 0x1aca, 1) == 3
        except Done:
            pass
        enabled = tuple(self.memory.read(root + off, 1) for off in (0x1740, 0x1760))
        saved = tuple(self.memory.read(tls + off, 4) for off in (0x3c, 0x40))
        return (self.starts, self.arms, self.polls, self.output, self.mapped,
                hex(self.memory.read(mask, 2)), enabled, saved)


if not __debug__:
    raise RuntimeError("Run with assertions enabled")

image = f.load_image()
print("RE-008 #3926 Linux x86-64 #115", f.SHA256)
for start, end in [(f.OUTER, 0x2af8bd3), (f.SELECTOR, 0x2cddea5),
                   (f.SELECT_START, 0x5ce2148), (0x5cf32b0, 0x5cf3303)]:
    assert image.exact_fde(start) == (start, end)
    print(hex(start), hex(end), hex(image.offset(start)))
slots = {0x64c6730: 0x5cf32b0, 0x64e0520: 0x5cf3b90, f.GOT_POLL: 0x5cf2d30}
assert sorted(r for r in image.relocations() if r[0] in slots) == sorted(
    (slot, 8, target, 0) for slot, target in slots.items()
)

r = Trace(image)
print("sum: starts, visited arms, polls, selector, event, mask, enabled, saved TLS")
for i in range(9):
    for total in ((i * 2**32 + 8) // 9, ((i + 1) * 2**32 + 8) // 9 - 1):
        # Leave the original fresh frame untouched when the timer is first.
        bits = 0 if i in (5, 6) else 0x19f
        actual = r.trace(state(total), bits=bits)
        print(f"{total:08x}", actual)
        winner = 6 if i == 6 else 5
        order = [(i + j) % 9 for j in range(9)]
        assert actual == ([i], order[:order.index(winner) + 1], [winner],
                          winner + 1, winner - 3, hex(bits | (1 << winner)),
                          (int(winner == 6), int(winner == 5)), (1, (total - 1) & word))

# A pending second poll must wrap all the way around to reach the ready first.
edge = state(0xaaaaaaab)
wrap = r.trace(edge, (0, 1))
print("wrap", wrap)
assert wrap == ([6], [6, 7, 8, 0, 1, 2, 3, 4, 5], [6, 5], 6, 2, '0x1bf', (0, 1), (1, 0xaaaaaaaa))

# Two outer invocations with no intervening writes to the frame or TLS.
pair = (0x4000, 0x12345678)
pending = r.trace(pair, (1, 1))
resume = r.trace(None)
print("pending", pending)
print("resume", resume)
assert pending == ([5], [5, 6, 7, 8, 0, 1, 2, 3, 4], [5, 6], 11, None, '0x19f',
                   (1, 1), (pair[1], 0x933404cc))
assert resume == ([6], [6], [6], 7, 3, '0x1df', (1, 0), (0x933404cc, 0x2c8d492c))

# Cooperative yield precedes the draw even on a fresh, unmasked tie.
yielded = r.trace(edge, bits=0, budget=1)
print("budget exhausted", yielded, "wake calls", r.wakes)
assert yielded == ([], [], [], 11, None, '0x0', (1, 1), edge) and r.wakes == 1

# Mutate only interpreter reads. Bound 8 and shift 33 both lose the tie.
control = r.trace(edge)
print("control", control)
assert control == ([6], [6], [6], 7, 3, '0x1df', (1, 0), (1, 0xaaaaaaaa))
for va, old, new, start in [(0x2cdcae2, 9, 8, 5), (0x5ce2120, 32, 33, 3)]:
    assert image.blob[image.offset(va)] == old
    changed = Trace(image, {va: new}).trace(edge, bits=0x19f)
    print("mutation", hex(va), old, new, changed)
    assert changed[0] == [start] and changed[2:5] == ([5], 6, 2)
    assert changed[-1] == control[-1]
