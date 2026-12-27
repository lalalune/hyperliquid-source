"""Exercise #115's actual caller of the in-place quote with both outflows."""
from collections import Counter
import sys

from inline import ENV, Inline
from outflow import cases, fixture, setup
from verify import HERE, MAX, POOLS, REGISTRY, SHA, STATE, TOKEN, USER, cpu, require

PAIR = 0x55DED30


class Pair(Inline):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real.update((Inline.entry, 0x43BD550))
        for slot, target in ((0x64E5D28, 0x4561220), (0x64E6790, 0x43BC4B0)):
            require(image.relative()[slot] == target, "reserve container growth relocation")
            self.memory.statics[slot] = target
            self.real.add(target)
        self.slots[0x6355830] = Pair.allocate
        self.slots[0x635DE30] = Pair.free

    def allocate(self):
        size = self.regs[cpu.RDI]
        require(size in (40, 4 * 184), "allocation size")
        self.allocations.append(size)
        ptr = ENV + len(self.allocations) * 1024
        self.regs[cpu.RAX] = ptr
        self.live[ptr] = size

    def free(self):
        addr = self.regs[cpu.RDI]
        require(self.live.pop(addr, None) == self.regs[cpu.RSI], "invalid release")

    def step(self, row):
        if row.va == Inline.entry:
            self.operations.append((self.regs[cpu.RDI], self.regs[cpu.RSI]))
        if row.va in (0x55DEDCF, 0x55DEDDE):
            self.amounts.append(self.regs[cpu.RAX])
        return super().step(row)

    def pair(self, inputs, flags=1, present=True):
        case, self.mode, prepare = fixture(*inputs)
        self.visits, self.updates = [], []
        self.fixture(*case, prepare=prepare)
        self.live = {}
        self.allocations, self.operations, self.amounts = [], [], []
        m = self.memory
        m.put_bytes(ENV, bytes(32))
        m.write(STATE + 0x7BC, 2, flags)
        m.write(REGISTRY + 24, 8, int(present))
        before = m.bytes_at(STATE, 4096 - 512)
        first = self.run(PAIR, {cpu.RDI: STATE, cpu.RSI: ENV, cpu.RDX: TOKEN,
                                cpu.RCX: self.mode, cpu.R8: USER, cpu.R9: POOLS})
        require(m.bytes_at(STATE, len(before)) == before, "input modified")
        require(not self.live, "unreleased storage")
        require([op for _, op in self.operations] == [3, 0], "operation order")
        require(self.operations[0][0] == self.operations[1][0], "different capture")
        withdrawn, borrowed = self.amounts
        total = self.regs[cpu.RDX]
        require(first == withdrawn, "first return")
        require(total == min(MAX, withdrawn + borrowed), "combined return")
        require(self.allocations.count(736) == int(total != 0), "temporary reserve count")
        return withdrawn, borrowed, total


def compare(image):
    machine = setup(Pair(image))
    counts, allocations = Counter(), Counter()
    rows = ["outflow_index withdrawn borrowed total"]
    control = None
    for i, inputs in enumerate(cases()):
        first, second, total = machine.pair(inputs)
        rows.append(f"{i} {first} {second} {total}")
        counts[bool(first), bool(second)] += 1
        allocations.update(machine.allocations)
        if first and second and control is None:
            control = inputs
    require(machine.real <= machine.seen, "missing sequence helpers")
    require(control is not None, "no joint successes")
    print("pairs", len(rows) - 1, "by nonzero legs", sorted(counts.items()))
    print("allocations released by size", sorted(allocations.items()))
    for flags, present in ((0, True), (257, True), (1, False)):
        require(machine.pair(control, flags, present) == (0, 0, 0), "blocked or absent")
        require(not machine.allocations, "unexpected storage")
    print("disabled, blocked and absent returned zeros without allocations")
    for pc, old, new, reason in (
            (0x55DEDC6, 3, 0, "operation order"),
            (0x55DEDE6, 0xDE, 0xF6, "combined return"),
            (0x55DEF88, 0xF2, 0xFA, "combined return")):
        require(image.blob[image.offset(pc)] == old, "sequence patch site")
        try:
            setup(Pair(image, {pc: new})).pair(control)
        except cpu.EvidenceError as exc:
            require(str(exc) == reason, f"unexpected failure {exc}")
            print(hex(pc), "detected", reason)
        else:
            raise cpu.EvidenceError("missed sequence mutation")
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    print("node #115", SHA)
    require(image.exact_fde(PAIR) == (PAIR, 0x55DEFC5), "parent extent")
    require(image.exact_fde(Inline.entry) == (Inline.entry, 0x55E16CA), "in-place extent")
    result = compare(image)
    path = HERE / "sequence.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(result)
    require(result == path.read_text(), "stored sequence")
