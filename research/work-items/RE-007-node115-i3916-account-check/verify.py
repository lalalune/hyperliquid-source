#!/usr/bin/env python3
"""RE-007: interpret node #115's check of one account, 0x2c38bc0 (see README.md). The binary is read, never executed.

    python3 verify.py             run every case and compare with vectors.txt
    python3 verify.py --write     write vectors.txt
    python3 verify.py --controls  also invert every conditional branch that the cases reach
"""
import itertools
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import x86_115 as x  # noqa: E402

ENTRY = 0x2C38BC0
# The perps of the account, the removal of its orders, its borrow-lend value, and the maps on the way.
PERPS, CANCEL, VALUE, HASH, FIND, COUNTS, POSITIONS, FREE = 0x2A84E60, 0x2BF9910, 0x369D2C0, 0x2B6E540, 0x26F7EB0, 0x26F6FF0, 0x64E6498, 0x64DF4A0
EX = x.HEAP_BASE
OUT, USER_AT, OWN, HEAP = EX + 0x1000, EX + 0x1100, EX + 0x1200, EX + 0x2000
NONE, QUOTE, MAX = 1 << 63, 7, (1 << 64) - 1
VECTORS = HERE / "vectors.txt"
SYSTEM, USER = bytes([0xBB]) * 20, bytes([0xBB]) * 19 + b"\0"


class Machine(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.calls.update({PERPS: self.perps, CANCEL: self.cancel, VALUE: self.value, HASH: self.hash, FIND: self.find, COUNTS: self.own})
        # Two pointers that the loader fills in.
        self.memory.statics.update({POSITIONS: 1, FREE: 2})
        self.slots.update({1: self.positions, 2: lambda machine: None})

    def words(self, at, *values):
        for i, v in enumerate(values):
            self.memory.write(at + 8 * i, 8, v & MAX)

    def expect(self, ok, what):
        if not ok:
            raise x.Halt("unexpected " + what)

    def is_user(self, at):
        return self.memory.bytes_at(at, 20) == self.user

    def perps(self, m):
        r = m.regs
        self.expect((r[x.RSI], r[x.RCX], r[x.R8], r[x.R9]) == (EX, 1, self.lend, QUOTE) and self.is_user(r[x.RDX]), "perps")
        tokens = self.case["perps"][self.log.count("perps")]
        self.log.append("perps")
        if tokens is None:
            return self.words(r[x.RDI], NONE)
        at = HEAP + 0x1000 * len(self.log)
        self.words(at, *tokens, 0)
        self.words(r[x.RDI], len(tokens), at, len(tokens))

    def cancel(self, m):
        r = m.regs
        self.expect((r[x.RDI], r[x.RDX], r[x.R8], r[x.R9]) == (EX, 2, 13, 0) and self.is_user(r[x.RSI]), "cancellation")
        self.log.append("cancel")

    def positions(self, m):
        self.expect(m.regs[x.RDI] == EX + 0x670 and self.is_user(m.regs[x.RSI]), "positions")
        m.regs[x.RAX] = 0x5151

    def value(self, m):
        r = m.regs
        self.expect((r[x.RSI], r[x.RDX], r[x.RCX]) == (0x5151, EX + 0x6C8, EX + 0x90), "value")
        value = self.case["values"][self.log.count("value")]
        self.log.append("value")
        m.memory.put_bytes(r[x.RDI], bytes(0x38))
        if isinstance(value, int):
            return m.memory.put_bytes(r[x.RDI], bytes([1, value]))
        borrowed, weighted = value
        self.words(r[x.RDI] + 8, borrowed)
        self.words(r[x.RDI] + 0x18, *weighted)

    def hash(self, m):
        self.expect((m.regs[x.RDI], m.regs[x.RSI]) == (0x5E1, 0x5E2) and self.is_user(m.regs[x.RDX]), "hash")
        m.regs[x.RAX] = 0x1234

    def find(self, m):
        self.expect((m.regs[x.RSI], m.regs[x.RDX]) == (EX + 0x9B0, 0x1234) and self.is_user(m.regs[x.RCX]), "row of counters")
        self.words(m.regs[x.RDI], 0xE417)

    def own(self, m):
        self.expect(self.memory.read(m.regs[x.RDI], 8) == 0xE417, "entry")
        m.regs[x.RAX] = OWN

    def result(self, case):
        self.case, self.log, self.user, self.lend = case, [], case["user"], case["lend"]
        self.memory.reset(0x10000)
        for at, size in ((EX, 0xC00), (OUT, 0x40), (OWN, 0xC8)):
            self.memory.put_bytes(at, bytes(size))
        self.memory.put_bytes(USER_AT, self.user + bytes(12))
        self.words(EX + 0x9E8, 0x5E1, 0x5E2)
        self.words(EX + 0xAB8, *case["counts"])
        self.words(OWN + 0x40, *case["counts"][::-1])
        before = self.memory.bytes_at(EX, 0xC00), self.memory.bytes_at(OWN, 0xC8)
        self.run(ENTRY, {x.RDI: OUT, x.RSI: EX, x.RDX: USER_AT, x.RCX: self.lend, x.R8: QUOTE})
        after = self.memory.bytes_at(EX, 0xC00), self.memory.bytes_at(OWN, 0xC8)
        for old, new, at in zip(before, after, (0xAB8, 0x40)):
            self.expect(old[:at] + old[at + 16:] == new[:at] + new[at + 16:], "change")
        words = [self.memory.read(at, 8) for at in (EX + 0xAB8, EX + 0xAC0, OWN + 0x40, OWN + 0x48)] + self.log
        tag, at, count = (self.memory.read(OUT + 8 * i, 8) for i in range(3))
        if tag in (NONE + 1, NONE + 2):
            return words + [["healthy", "recovered"][tag - NONE - 1]]
        words += ["risk", "none" if tag == NONE else "%d:%s" % (count, ",".join(str(self.memory.read(at + 8 * i, 8)) for i in range(count)))]
        return words + list(self.memory.bytes_at(OUT + 0x18, 2))


def every():
    lists = (None, (), (3, QUOTE))
    small, large = (999_999, (0, 999_998, 999_999)), (1_000_000, (0, 999_999, 1_000_000))
    values = (0, 0x33, (5, (5, 5, 5)), (6, (5, 6, 6)), small, large, (6, (0, 0, 5)), (2_000_000, (0, 0, 1_999_999)))
    for lend, user in itertools.product((0, 1), (USER, SYSTEM)):
        for perps in itertools.product(lists, repeat=2):
            for looks in itertools.product(values, repeat=2) if lend else [(5, 5)]:
                yield dict(user=user, lend=lend, perps=perps, values=looks, counts=(3, 4))
    for counts in ((MAX, 0), (0, MAX), (MAX - 1, MAX - 1)):
        yield dict(user=USER, lend=0, perps=((), None), values=(5, 5), counts=counts)


def line(case, words):
    def tokens(t):
        return "none" if t is None else "%d:%s" % (len(t), ",".join(map(str, t)))

    def value(v):
        return "status:%d" % v if isinstance(v, int) else ":".join(map(str, (v[0], *v[1])))

    given = [case["user"].hex(), case["lend"], *map(tokens, case["perps"]), *map(value, case["values"]), *case["counts"]]
    return " ".join(map(str, given)) + "|" + " ".join(map(str, words))


def outcome(machine, case):
    try:
        return line(case, machine.result(case))
    except (x.Halt, x.Panicked, x.EvidenceError, IndexError) as error:
        return "stopped: %s" % type(error).__name__


def check(ok, text):
    print(("ok   " if ok else "FAIL ") + text, flush=True)
    if not ok:
        sys.exit(1)


def main():
    image = x.load_image()
    check(True, "SHA-256 " + x.SHA256)
    low, high = image.exact_fde(ENTRY)
    check(low == ENTRY, "FDE %#x..%#x (%d B)" % (low, high, high - low))
    cases = list(every())
    machine = Machine(image)
    expected = [line(case, machine.result(case)) for case in cases]
    if "--write" in sys.argv:
        VECTORS.write_text("\n".join(expected) + "\n")
    check(VECTORS.read_text().splitlines() == expected, "%d calls equal vectors.txt" % len(cases))
    rows = x.decode_range(image, low, high - next(n for n in range(9) if image.blob[image.offset(high - 1 - n)] != 0xCC))
    print("%d of %d instructions reached" % (sum(r.va in machine.seen for r in rows), len(rows)))
    if "--controls" not in sys.argv:
        return
    check([outcome(Machine(image), case) for case in cases[::50]] == expected[::50], "null control: unmodified bytes, no effect")
    silent, noticed = [], 0
    for row in rows:
        if row.op != "jcc" or row.va not in machine.seen:
            continue
        at = row.va + (1 if row.data[0] == 0x0F else 0)
        mutant = Machine(image, {at: image.blob[image.offset(at)] ^ 1})
        mutant.step_limit = 20_000
        if any(outcome(mutant, case) != wanted for case, wanted in zip(cases, expected)):
            noticed += 1
        else:
            silent.append(hex(row.va))
    print("%d inverted branches are noticed, %d are not: %s" % (noticed, len(silent), silent))


if __name__ == "__main__":
    main()
