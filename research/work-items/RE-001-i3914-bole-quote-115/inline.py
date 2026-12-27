"""RE-001 #3914. Compare #115 in-place outflows with the portfolio quote."""
from collections import Counter
import struct

from outflow import cases, fixture, setup
from paired import Other, Trace
from verify import CLONE, POS, POOLS, ROW, SHA, STATE, TOKEN, USER, cpu, require

ENV = cpu.HEAP_BASE + 0x3600
OUTER, DATA, ACCOUNT = ENV + 0x80, ENV + 0x100, ENV + 0x200


class Inline(Other):
    entry = 0x55DEFD0
    copies = Other.copies + (271, 184)

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real.update((0x4DD2CA0, 0x57EB7C0, 0x5816410))
        self.slots[0x635DE30] = Inline.free

    def free(self):
        if self.regs[cpu.RDI] == POS:
            require(self.regs[cpu.RSI] == 40 and self.live, "replace original user")
            self.released += 1
        else:
            super().free()

    def simulate(self, inputs, trial, occupied, borrowed, flags=1):
        case, self.mode, prepare = fixture(*inputs)
        self.visits, self.updates = [], []
        self.released = 0
        self.fixture(*case, prepare=prepare)
        m = self.memory
        m.put_bytes(ENV, bytes(1024))
        m.write(STATE + 0x7BC, 2, flags)
        m.put_bytes(ENV, struct.pack("<6Q", STATE, ENV + 48, ENV + 72, ENV + 80, ACCOUNT, OUTER))
        m.write(ENV + 72, 8, TOKEN)
        m.write(ENV + 80, 1, self.mode)
        if borrowed:
            m.put_bytes(ACCOUNT, struct.pack("<QQ", 2**63 + 1, USER))
        else:
            m.copy(ACCOUNT, USER, 56)
        m.put_bytes(OUTER, struct.pack("<5Q", 1, DATA, 0, occupied, POOLS))
        if occupied:
            m.copy(DATA, ROW, 184)
            m.write(ROW + 32, 8, 0)  # Only the override has cash.

        def snapshot():
            return {addr: m.bytes_at(addr, size) for addr, size in (
                (ROW, 184), (POOLS, 40), (OUTER, 40), (DATA, 184),
                (ACCOUNT, 56), (USER, 56), (POS, 40))}

        expected = snapshot()
        value = self.run(self.entry, {cpu.RDI: ENV, cpu.RSI: case[0]})
        _, state, updates = trial
        amount = 0
        if flags != 1:
            require(not self.visits, "access denied after helper call")
            state, updates = None, []
        if state is not None:
            out, clone = state
            amount = int.from_bytes(out[240:248], "little")
            expected[OUTER] = struct.pack("<5Q", 1, DATA, 0, 1, POOLS)
            expected[DATA] = struct.pack("<Q", TOKEN) + out[:176]
            expected[ACCOUNT] = out[176:232]
            require(m.bytes_at(CLONE, 40) == clone, "position contents")
        require(value == amount, "returned amount")
        require(self.updates == updates, "reserve update arguments")
        require(self.live == (state is not None), "clone ownership")
        require(self.released == int(self.live and not borrowed), "position releases")
        for addr, data in snapshot().items():
            require(expected[addr] == data, f"state at {addr:#x}")


def compare(image):
    machine, quote = setup(Inline(image)), setup(Trace(image))
    counts, controls = Counter(), {}
    for inputs in cases():
        trial = quote.trial(*fixture(*inputs))
        tag = trial[0][-2]
        if trial[1] is not None:
            controls.setdefault(inputs[0], (inputs, trial))
        for occupied in (False, True):
            for borrowed in (False, True):
                machine.simulate(inputs, trial, occupied, borrowed)
                counts[tag] += 1
    require(machine.real <= machine.seen, "missing in-place helpers")
    print("outflows", sum(counts.values()), "applied", counts[0] + counts[1],
          "no-op", counts[2], "refused", counts[3])
    require(set(controls) == {0, 3}, "positive controls")
    for op, (inputs, trial) in controls.items():
        for flags in (0, 256, 257):
            for borrowed in (False, True):
                machine.simulate(inputs, trial, True, borrowed, flags)
        print("op", op, "denied without helper calls in 6 cases")
    inputs, trial = controls[3]
    for pc, old, new, reason in (
            (0x55DF073, 0x85, 0x84, "access denied after helper call"),
            (0x55E1593, 0x11, 0x10, f"state at {ACCOUNT:#x}"),
            (0x55E15B2, 0xE8, 0xE0, "returned amount")):
        require(image.blob[image.offset(pc)] == old, "corruption site")
        changed = setup(Inline(image, {pc: new}))
        try:
            changed.simulate(inputs, trial, False, True, 0 if pc == 0x55DF073 else 1)
        except cpu.EvidenceError as exc:
            require(str(exc) == reason, f"unexpected failure {exc}")
            print(hex(pc), "detected", reason)
        else:
            raise cpu.EvidenceError(f"missed corruption at {pc:#x}")


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    require(image.exact_fde(Inline.entry) == (Inline.entry, 0x55E16CA), "in-place extent")
    print("node #115", SHA)
    compare(image)
