"""Compare the uncapped loop and Rust closure through shared #115 account helpers."""
from collections import Counter
from itertools import product
import json
import runpy
import struct
import sys

from compare import DEQUE, MAP, TREE, Probe, Rust
from verify import ENTRY, HERE, INPUT, OUTPUT, SHA, USER, Retry, cpu, require

quote = runpy.run_path(str(HERE.parent / "RE-001-i3914-bole-quote-115/verify.py"))
Quote, CLONE = quote["Quote"], quote["CLONE"]
POS, POOL, META = (cpu.HEAP_BASE + n for n in (2304, 2560, 4608))
SCALE, MAX = 10**14, 2**64 - 1
ADDRESS = bytes(range(20))
DIRECT = {
    0x6E9: ("Clone5clone", 0x24F1660),
    0x7D3: ("5entry", 0x2DB34C0),
    0x7DB: ("10or_default", 0x2423E80),
    0x150F: ("drop_in_place", 0x2C9AFA0),
}
GOT = {
    "memcpy": 0x64DF508, "_rjem_sdallocx": 0x64DF4A0, "checks6equity": 0x64E7830,
    "__udivti3": 0x64DFAF8, "checks6accrue": 0x64E7828, "checks9direction": 0x64E7838,
    "14quantity_alert": 0x64E4EA8,
}


class Accounting(Quote):
    copies = Quote.copies + (160, 168, 224, 256, 272)
    probe = None

    def __init__(self, image, compiled=False, corrupt=None):
        super().__init__(image)
        self.real.update((TREE, 0x2C9AFA0, Retry.maximum, 0x2BBC750))
        for slot, addr in ((0x64E71B8, 0x434F790), (0x64E7848, 0x36A0FE0), (0x64E7850, 0x369FF10)):
            require(image.relative()[slot] == addr, "GOT target")
            self.real.add(addr)
            self.memory.statics[slot] = addr
        if compiled:
            self.link(image)
            if corrupt:
                at, old, new = corrupt
                require(self.probe.blob[at] == old, "control opcode or constant")
                self.probe.blob[at] = new

    def link(self, image):
        p = self.probe = Probe(image, maximum=Retry.maximum)
        self.real.update((p.tree, p.deque))
        fields = json.loads((HERE / "relocations.json").read_text())["fields"]
        unresolved = []
        for field in fields:
            at = field["offset"]
            if at in DIRECT:
                role, address = DIRECT[at]
                require(role in field["to"], "callee role")
                p.resolve(field, 4, address)
            elif "literal" in field:
                # The interpreter reads data from the node by default.
                # Supply the probe's own literals at their synthetic VAs.
                disp, = struct.unpack_from("<i", p.blob, at)
                data = bytes.fromhex(field["literal"])
                self.memory.statics[ENTRY + at + 4 + disp] = int.from_bytes(data, "little")
            elif field["kind"] == 9:
                for role, slot in GOT.items():
                    if field["to"].endswith(role):
                        p.resolve(field, 9, slot)
                        break
            if p.blob[at:at + 4] == bytes(4):
                # Unused drops, diagnostics, panics and other cold paths.
                p.resolve(field, field["kind"], 0x19000000 + 8 * len(unresolved))
                unresolved.append(hex(at))
        print("unresolved fields", unresolved)

    def read_code(self, va, count):
        if self.probe and ENTRY <= va < ENTRY + len(self.probe.blob):
            return self.probe.blob[va - ENTRY:va - ENTRY + count]
        return super().read_code(va, count)

    def step(self, row):
        va = row.va
        if va in self.real:
            if self.probe:
                va = {self.probe.tree: TREE, self.probe.deque: DEQUE}.get(va, va)
            self.visits.append(va)
        if va == Retry.maximum:
            r, m = self.regs, self.memory
            opts = r[cpu.R9]
            require(m.read(opts, 8) == m.read(opts + 16, 2) == 0, "default limits")
            self.maximum_result = r[cpu.RDI]
        if va == ENTRY + 0x210:
            at = self.maximum_result
            failed = self.memory.read(at, 1)
            self.bases.append(-self.memory.read(at + 1, 1) if failed else self.memory.read(at + 8, 8))
        if va == (Rust.reserve if self.probe else Retry.reserve):
            self.attempts.append(self.regs[cpu.R14])
        return super().step(row)

    def trial(self, op, amount, shares, active, cash, index, bound, cap, user_cap, ltv, *, prepare=None):
        self.visits, self.bases, self.attempts = [], [], []
        self.live, self.alerts = False, 0
        m = self.memory
        m.reset(16384)
        m.put_bytes(USER, bytes(15000))
        m.put_bytes(META + 32, struct.pack("<QQ", META + 256, 18))
        m.put_bytes(USER, struct.pack("<4Q", 1, POS, 0, 1))
        m.put_bytes(POS, struct.pack("<5Q", 17, 109, shares, 109, shares))
        m.put_bytes(INPUT, struct.pack("<7Q", int(amount is not None), amount or 0, op, bound, MAP, META, 17))
        m.put_bytes(INPUT + 68, ADDRESS)
        m.put_bytes(MAP, struct.pack("<4Q", 1, POOL, 0, 1))
        m.write(POOL, 8, 17)
        m.put_bytes(POOL + 8, struct.pack("<3Q", int(ltv is not None), ltv or 0, 5_000_000))
        m.put_bytes(POOL + 32, struct.pack("<3Q", cash, 3, 4))
        side = 64 + 32 * (op & 1)
        m.put_bytes(POOL + 8 + side, struct.pack("<4Q", active, cap, user_cap, index))
        m.put_bytes(POOL + 8 + (side ^ 32), struct.pack("<4Q", 100, 3000, 1000, SCALE))
        if prepare is not None:
            prepare(m)
        before = m.bytes_at(USER, CLONE - USER)
        result = self.run(ENTRY, {cpu.RDI: OUTPUT, cpu.RSI: USER, cpu.RDX: INPUT})
        require(result == OUTPUT and before == m.bytes_at(USER, len(before)), "caller input or return")
        require(len(self.bases) == self.visits.count(Retry.maximum), "maximum count")
        require(bool(self.bases) == (amount is None), "unexpected maximum")
        tag = m.read(OUTPUT, 8)
        require(tag in (0, 1, 2, 3) and self.live == (tag < 2), "ownership")
        code, state, projection = None, None, []
        if tag == 3:
            code = m.read(OUTPUT + 8, 1)
        if self.live:
            require(m.read(OUTPUT + 184, 8) == CLONE and m.read(CLONE, 8) == 17, "clone")
            require(m.bytes_at(OUTPUT + 240, 20) == ADDRESS, "address")
            require(m.read(OUTPUT + 272, 1) == int(op in (1, 2)), "direction")
            state = (m.bytes_at(OUTPUT, 273), m.bytes_at(CLONE, 40))
            leg = CLONE + 8 + (op & 1) * 16
            projection = [m.read(x, 8) for x in (OUTPUT + 264, leg, leg + 8, OUTPUT + side,
                                                  OUTPUT + 24, OUTPUT + 32, OUTPUT + 40)]
        return tag, code, projection, self.alerts, self.bases, self.attempts, self.visits, state


def cases():
    for op, amount in product(range(4), (None, 0, 1, 19, 20, 99, 100, 101, 1000, MAX)):
        for index in (0, 1, SCALE - 1, SCALE, SCALE + 1, 3 * SCALE // 2, MAX):
            yield op, amount, 100, 200, 1000, index, 100, 3000, 1000, SCALE // 2
        for shares, active, cash in ((0, 200, 1000), (1, 0, 100), (100, 100, 0), (100, 100, 99),
                                     (100, 100, MAX-95), (100, 100, MAX), (MAX, MAX, 1000), (100, 10, 100)):
            yield op, amount, shares, active, cash, SCALE, 100, 3000, 1000, SCALE // 2
        for cap, user in ((200, 1000), (3000, 100), (280, 230)):
            yield op, amount, 100, 200, 1000, SCALE, 100, cap, user, None
        for bound in (0, 19, 20, 1000):
            yield op, amount, 100, 200, 1000, SCALE + 1, bound, 3000, 1000, 0


def sequence(values):
    return ",".join(map(str, values)) or "-"


def replay(image):
    target, built = Accounting(image), Accounting(image, True)
    counts, visits = Counter(), Counter()
    lines = ["op amount shares active cash index bound cap user_cap ltv tag code "
             "moved,carried,shares,total,cash,fees,pending alerts bases attempts"]
    for i, args in enumerate(cases()):
        try:
            result = target.trial(*args)
            other = built.trial(*args)
            require(result == other, f"caller mismatch at {i} {result[:6]} {other[:6]}")
        except Exception:
            print("failed case", i, args)
            raise
        tag, code, projection, alerts, bases, attempts, calls, _ = result
        visits.update(calls)
        counts[args[0], tag] += 1
        lines.append(" ".join(map(str, (*args, tag, code, sequence(projection), alerts,
                                        sequence(bases), sequence(attempts)))))
    require(len(lines) == 881 and visits[Retry.maximum] == 163, "trial count")
    print("matched cases", len(lines) - 1, "operations and tags", sorted(counts.items()))
    print("matched helper entries", sum(visits.values()), [(hex(k), v) for k, v in sorted(visits.items())])
    for change in ((0x10AB, 0x83, 0x87), (0xB9, 0x3F, 0x3E), (0xD7, 0x3F, 0x3E)):
        altered = Accounting(image, True, change)
        output = attempts = 0
        for args in cases():
            if change[0] == 0x10AB:
                if args[0] not in (1, 2):
                    continue
            elif args[1] is not None:
                continue
            a, b = target.trial(*args), altered.trial(*args)
            output += a[:3] != b[:3]
            attempts += a[5] != b[5]
        require(output or attempts, "missed accounting corruption")
        print("compiled change", hex(change[0]), "output changes", output, "attempt changes", attempts)
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    image = cpu.load_image(expected=SHA)
    print("node #115", SHA)
    text = replay(image)
    path = HERE / "accounting.txt"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    require(path.read_text() == text, "uncapped accounting vectors")
