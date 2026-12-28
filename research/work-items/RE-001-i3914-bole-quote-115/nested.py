"""Compare the nested and inlined outflow sequences in the #115 image."""
from collections import Counter

from composed import Observe
from inline import Inline
from outflow import cases, setup
from paired import CALLEES
from settlement import Settlement
from verify import SHA, cpu, require

PARENT, LEG, WRAPPER = 0x2C622F0, 0x2C62590, 0x2762570
ROLES = {
    **CALLEES, LEG: Inline.entry, 0x2BBBBA0: 0x5493080, 0x2DC3900: 0x4DD2CA0,
    0x24BBC90: 0x57EB7C0, 0x24E29D0: 0x5816410,
}


class Nested(Observe):
    parent = PARENT
    entry = Settlement.entry
    copies = Observe.copies + (224, 168, 272, 280)

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real.difference_update(ROLES.values())
        self.real.update(ROLES)
        self.real.update((WRAPPER, self.entry))

    def run(self, entry, args):
        self.statuses = []
        return super().run(self.parent, args)

    def step(self, row):
        if row.va == LEG:
            self.operations.append((self.regs[cpu.RDI], self.regs[cpu.RSI]))
        if row.va == WRAPPER:
            self.output = self.regs[cpu.RDI]
        if row.va == 0x2C62658:
            tag = self.memory.read(self.output, 8)
            code = self.memory.read(self.output + 8, 1) if tag == 3 else None
            self.statuses.append((tag, code))
        if row.va == self.entry:
            request = self.regs[cpu.RDX]
            require(self.memory.read(request, 8) == 0, "unexpected supplied amount")
            require(self.memory.read(request + 16, 8) == self.operations[-1][1], "forwarded operation")
            policy = bytes([2 * (1 - self.mode), self.mode ^ 3])
            require(self.memory.bytes_at(request + 0x58, 2) == policy, "nested policy")
        if row.va in (self.parent + 0x9F, self.parent + 0xAE):
            self.amounts.append(self.regs[cpu.RAX])
        return super().step(row)


def compare(image):
    nested, inline = setup(Nested(image)), setup(Observe(image))
    statuses = Counter()
    ratios = 0
    for i, case in enumerate(cases()):
        a, b = nested.trial(case), inline.trial(case)
        require(a == b, f"sequence difference {i}")
        require(len(nested.statuses) == 2, "wrapper returns")
        for (tag, code), value in zip(nested.statuses, a[0][:2], strict=True):
            require((tag < 2) == bool(value), "returned amount for status")
            statuses[tag, code] += 1
        left = [ROLES.get(v, v) for v in nested.visits if v not in (WRAPPER, nested.entry)]
        right = [v for v in inline.visits if v != 0x369FF10]
        ratios += inline.visits.count(0x369FF10)
        require(left == right, "helper roles")
    require(nested.real <= nested.seen, "unseen nested helpers")
    print("pairs", i + 1, "ratios computed inline at 0x2bb7270", ratios)
    print("wrapper (tag, code)", sorted(statuses.items()))
    case = next(cases())
    for flags, present, code in ((0, True, 10), (257, True, 10), (1, False, 12)):
        require(nested.trial(case, flags, present) == inline.trial(case, flags, present),
                "denied or absent sequence")
        require(nested.statuses == [(3, code)] * 2, "wrapper refusal")
        require(nested.visits.count(nested.entry) == (2 if present is False else 0),
                "settlement entry count")
        print("flags", flags, "present", present, "both codes", code)
    for pc, old, new in ((0x2C625CD, 3, 2), (0x27625D2, 10, 12)):
        require(image.blob[image.offset(pc)] == old, "wrapper corruption site")
        changed = setup(Nested(image, {pc: new}))
        if old == 3:
            try:
                changed.trial(case)
            except cpu.EvidenceError as exc:
                require(str(exc) == "nested policy", "unexpected corruption")
            else:
                raise cpu.EvidenceError("missed selector corruption")
        else:
            require(changed.trial(case, 0)[0] == (0, 0, 0), "blocked result")
            require(changed.statuses == [(3, new)] * 2, "missed denial byte")
        print(hex(pc), "detected", old, "to", new)


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    print("node #115", SHA)
    for entry, end in ((PARENT, 0x2C62585), (LEG, 0x2C6281A), (WRAPPER, 0x2762876),
                       (Settlement.entry, 0x2BB9893), (Inline.entry, 0x55E16CA)):
        require(image.exact_fde(entry) == (entry, end), "sequence FDE")
    compare(image)
