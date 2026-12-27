"""Compare both #115 quote implementations including intermediate calls and state."""
from collections import Counter
from verify import CLONE, END, ENTRY, HERE, OUT, SHA, STATE, Quote, cases, cpu, require

SECOND, LIMIT = 0x55E16D0, 0x55E3762
# Roles on the populated one-row path. The clone helpers differ on other paths.
CALLEES = {
    0x24CB0A0: 0x57F3BA0, 0x24CCAC0: 0x57F7DA0, 0x24F1660: 0x5853850,
    0x2517C30: 0x4FD5510, 0x2DB34C0: 0x4DC8A10, 0x2423E80: 0x4DA7270,
    0x2BBF970: 0x5A0B300,
}


class Trace(Quote):
    def step(self, row):
        r, mem = self.regs, self.memory
        if row.va in self.real:
            self.visits.append(row.va)
        if row.va in (0x2BBF970, 0x5A0B300):
            ptr = r[cpu.R8]
            if row.va == 0x2BBF970:
                require(ptr == 0, "cap flag")
            else:
                require(mem.read(ptr, 8) == STATE + 0x90, "metadata pointer")
                policy = bytes((3 ^ self.mode, 2 * (1 ^ self.mode), 0))
                require(mem.bytes_at(ptr + 8, 3) == policy, "policy bytes")
            self.updates.append((r[cpu.RDX], r[cpu.RCX], mem.read(r[cpu.R9], 8),
                                 mem.read(mem.read(r[cpu.RSP] + 8, 8), 8)))
        return super().step(row)

    def trial(self, case, mode, prepare=None):
        self.mode = mode
        self.visits, self.updates = [], []
        fields = self.evaluate(*case, prepare=prepare)
        state = None
        if self.live:
            state = (self.memory.bytes_at(OUT, 248), self.memory.bytes_at(CLONE, 40))
        return fields, state, self.updates


class Other(Trace):
    entry = SECOND
    conversion, equity, cap_site, scale_site = 0x55E1C91, 0x55E2C75, 0x55E21A2, 0x55E2885

    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = {CALLEES.get(va, va) for va in self.real}


def compare(image):
    first, second = Trace(image), Other(image)
    counts = Counter()
    stored = (HERE / "vectors.txt").read_text().splitlines()[1:]
    for case, vector in zip(cases(), stored, strict=True):
        for mode in (0, 1):
            a, b = first.trial(case, mode), second.trial(case, mode)
            require(a == b, f"state or trace difference {case} mode {mode}")
            require(" ".join(map(str, (*case, *a[0]))) == vector, "stored projection")
            require([CALLEES.get(va, va) for va in first.visits] == second.visits, "helper order")
            counts.update(first.visits)
    require(first.real == set(counts), "missing helper")
    print("pairs", len(stored) * 2, "helper visits per image", sum(counts.values()))
    for va in sorted(counts):
        print(hex(va), hex(CALLEES.get(va, va)), counts[va])


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    require(image.exact_fde(ENTRY) == (ENTRY, END), "first quote extent")
    require(image.exact_fde(SECOND) == (SECOND, LIMIT), "second quote extent")
    print("node #115", SHA)
    compare(image)
    # Both changes leave the direct flag in the first implementation alone.
    for pc, old, new, mode in ((0x55E2AC8, 0, 1, 0), (0x55E1790, 1, 0, 1)):
        require(image.blob[image.offset(pc)] == old, "policy patch site")
        trial = Other(image, {pc: new})
        case = next(row for row in cases() if row[:2] == (1, 100))
        try:
            trial.trial(case, mode)
        except cpu.EvidenceError as exc:
            require(str(exc) == "policy bytes", "unexpected policy failure")
            print(hex(pc), "mode", mode, "rejected changed policy record")
        else:
            raise cpu.EvidenceError("missed policy corruption")
    for pc in (0x55E17F4, 0x55E1812):
        require(image.blob[image.offset(pc)] == 0x3F, "factor patch site")
        trial = Other(image, {pc: 0x3E})
        baseline = Trace(image)
        case = next(row for row in cases() if row[:2] == (1, 100) and row[9] == 2**64 - 96)
        a, b = baseline.trial(case, 0), trial.trial(case, 0)
        require(a[0][-2:] != b[0][-2:], "missed changed output")
        print(hex(pc), "changed returned projection", a[0][-1], "to", b[0][-1])
