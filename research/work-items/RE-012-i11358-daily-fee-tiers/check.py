#!/usr/bin/env python3
"""Interpret when node #115 selects fee rates, and the stake level that it uses.

The captured program is never run. `tools/x86_115.py` reads its bytes as data.
Without arguments the result is compared with vectors.tsv. `--write` replaces that file.
"""
import datetime
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-004-node115-fee-tier-selection-115"))
import selection_emu as S  # noqa: E402
import x86_115 as X  # noqa: E402

DRIVER, SPOT_LANE, DEX_LANE, EACH_USER, FIND = 0x54C7B10, 0x5B012A0, 0x5B015A0, 0x5B33D50, 0x45547E0
BEGIN_BLOCK, CALL = 0x54B66B0, 0x54BA941
DEXES, TOKENS, USERS, BEFORE = (S.H + at for at in (0x9000, 0xB000, 0xC000, 0x6200))
EPOCH = 719163  # days from year 0 to 1970

# chain, (day, second) of the clock before and after the block
GATES = [
    (chain, before, after)
    for chain in range(4)
    for before, after in [
        ((0, 0), (20089, 5)),
        ((20089, 86399), (20090, 0)),
        ((20089, 0), (20089, 59)),
        ((20089, 59), (20089, 60)),
        ((20089, 3599), (20089, 3600)),
        ((20089, 0), (20089, 86399)),
        ((20089, 30), (20090, 30)),
        ((20089, 30), (20090, 90)),
        ((20090, 10), (20089, 70)),
    ]
]
# chain, delegated, largest supply of the native token
LEVELS = [
    (3, 0, 10**17),
    (3, 10**13, 10**17),
    (3, 123_456_789_012, 99_999_999_999_999_999),
    (3, 10**13, 0),
    (3, 10**13, None),
    (2, 10**13, 1),
    (2, 10**13, 0),
    (2, 10**13, None),
    (1, 2**64 - 1, 3),
    (0, 1, 2**64 - 1),
]
# The last two blocks of the test in `hl-node`: before any volume, and with 2,000
# as a maker of 2,000 in all. The rows are those of the test.
VIP = ((0.0004, 0.00008, 0.0007, 0.0004, 0, 1.0), (0.0003, 0.00005, 0.0007, 0.0004, 20_009_999, 1.0))
MM = ((1.5, -0.00002),)
RATES = [
    ("no volume reaches each row for makers", (), VIP, MM, (), (0, 0), 0, None,
     [((0.0004, -0.00002, 0.0007, -0.00002), 0.0, 1.0)], "selected"),
    ("the second row for volume", (), VIP, MM, (), (2000, 0), 2000, None,
     [((0.0003, 0.00005, 0.0007, 0.0004), 0.0, 1.0)], "selected"),
]


def date_word(days):
    """The packed date of chrono, from days since 1970."""
    date = datetime.date.fromordinal(EPOCH + days)
    return date.year << 13 | date.timetuple().tm_yday << 4


class Selected(Exception):
    pass


def drive(image, gate, patches=None, supply=777, dexes=((0, 40), (18, 2), (7, 100))):
    """What `0x54c7b10` hands to the selection of each user, or None if it returns before."""
    chain, before, after = gate
    m = X.Machine(image, patches)
    m.real = frozenset((FIND,))
    mem = m.memory
    mem.reset(S.USED)
    w = mem.write
    mem.put_bytes(S.EXCHANGE, bytes(0x4100))
    w(S.EXCHANGE + 0x60, 4, date_word(after[0]))
    w(S.EXCHANGE + 0x64, 4, after[1])
    w(S.EXCHANGE + 0xB9A, 1, chain)
    w(BEFORE, 4, date_word(before[0]))
    w(BEFORE + 4, 4, before[1])
    # Native token 5, and the ring of (token, largest supply) at spot +0x510.
    w(S.EXCHANGE + 0x80, 4, 1)
    w(S.EXCHANGE + 0x88, 8, 5)
    rows = ((1, 11), (5, supply), (9, 99)) if supply is not None else ((1, 11), (9, 99))
    mem.put_bytes(TOKENS, b"".join(struct.pack("<2Q", *row) for row in rows))
    for i, word in enumerate((4, TOKENS, 0, len(rows))):
        w(S.EXCHANGE + 0x80 + 0x510 + 8 * i, 8, word)
    w(S.EXCHANGE + 0x7C8, 8, DEXES)
    w(S.EXCHANGE + 0x7D0, 8, len(dexes))
    for i, (word, _) in enumerate(dexes):
        w(DEXES + 0x510 * i + 0x50, 8, word)
    # The vector of the map of users at +0x968.
    w(S.EXCHANGE + 0x970, 8, USERS)
    w(S.EXCHANGE + 0x978, 8, 3)
    today = date_word(after[0])

    def window(mach, rdi, value):
        S.require((mach.regs[X.RDI], mach.regs[X.RSI] & X.MASK[4], mach.regs[X.RDX]) == (rdi, today, 14), "window")
        mach.regs[X.RAX] = value

    def each_user(mach):
        work = mach.regs[X.RSI]
        users, count, state = (mem.read(work + 8 * i, 8) for i in range(3))
        S.require((users, count) == (USERS, 3), "all users")
        exchange, day, lane, option = (mem.read(state + 8 * i, 8) for i in range(4))
        S.require((exchange, mem.read(day, 4)) == (S.EXCHANGE, today), "exchange and day")
        found = mem.read(option + 8, 8) if mem.read(option, 8) else None
        raise Selected({"lane": mem.read(lane, 8), "supply": found})

    m.calls[SPOT_LANE] = lambda mach: window(mach, S.EXCHANGE + 0x80, 1)

    def dex(mach):
        index = (mach.regs[X.RDI] - DEXES) // 0x510
        window(mach, DEXES + 0x510 * index, dexes[index][1])

    m.calls[DEX_LANE] = dex
    m.calls[EACH_USER] = each_user
    try:
        m.run(DRIVER, {X.RDI: S.EXCHANGE, X.RSI: BEFORE})
    except Selected as result:
        return result.args[0]
    return None


class Staked(S.Run):
    """The selection of one user, with a chain and four empty stake requirements."""

    def __init__(self, image, chain, delegated, supply, patches=None):
        # A stake row keeps a change of the rates out of the result.
        case = ("", (), (), (), ((0.0, 0.0),), (0, 0), 0, (delegated, supply or 0), [], "")
        super().__init__(image, case, "0x54c2af0", patches)
        self.none = supply is None
        self.m.memory.write(S.EXCHANGE + 0xB9A, 1, chain)

    def on_staked_vector(self, m):
        super().on_staked_vector(m)
        at = S.H + 0x1F000
        m.memory.put_bytes(at, bytes(32))
        for i, value in enumerate((4, at, 4)):
            m.memory.write(m.regs[X.RDI] + 8 * i, 8, value)

    def level(self):
        self.m.memory.statics[0x64DF4A0] = S.MARK_STAKED + 0x100
        self.m.slots[S.MARK_STAKED + 0x100] = lambda m: None
        args = {X.RDI: S.OUT, X.RSI: S.EXCHANGE, X.RDX: S.USER_AT, X.RCX: S.TODAY, X.R8: 0, X.R9: int(not self.none)}
        self.m.run(self.start, args, (self.staking[1],))
        mem = self.m.memory
        pointer, count = mem.read(S.OUT + 8, 8), mem.read(S.OUT + 16, 8)
        # No record means the default state, whose level is 0.
        return mem.read(pointer + 0x28, 8) if count else 0


def levels(image, patches=None):
    old, X.decode = X.decode, S.decode_local
    try:
        return [Staked(image, *case, patches).level() for case in LEVELS]
    finally:
        X.decode = old


def table(image):
    out = ["kind\tchain\tbefore_day\tbefore_second\tday\tsecond\tselects"]
    for gate in GATES:
        chain, before, after = gate
        result = drive(image, gate)
        # Chain 2 takes the DEXes of a fixed set, which has 0 and 18.
        want = {"lane": 1 + 40 + 2 + (0 if chain == 2 else 100), "supply": 777}
        S.require(result in (None, want), "inputs of the selection: %r" % result)
        out.append("\t".join(map(str, ("gate", chain, *before, *after, int(result is not None)))))
    out.append("kind\tchain\tdelegated\tsupply\tlevel_bits")
    for (chain, delegated, supply), bits in zip(LEVELS, levels(image)):
        out.append("level\t%d\t%d\t%s\t%016x" % (chain, delegated, "-" if supply is None else supply, bits))
    return "\n".join(out) + "\n"


# address, byte of the target, other byte, what it changes
CONTROLS = [
    (0x54C7C54, 0x75, 0x74, "the chain with the other period"),
    (0x54C7CB6 + 1, 0x84, 0x85, "the same minute"),
    (0x54C7CC8 + 1, 0x8D, 0x8F, "the same day"),
]
LEVEL_CONTROLS = [
    (0x54C379F + 2, 0x44, 0x45, "the supply of chain 2"),
    (0x54C3AB1, 0x08, 0x20, "a supply of 0"),
]


def main():
    image = X.load_image(X.BINARY, S.SHA)
    S.require(image.exact_fde(DRIVER)[0] == DRIVER, "driver")
    at = image.offset(CALL)
    target = CALL + 5 + struct.unpack_from("<i", image.blob, at + 1)[0]
    first, end = image.exact_fde(BEGIN_BLOCK)
    S.require(first <= CALL < end and (image.blob[at], target) == (0xE8, DRIVER), "caller")
    S.require(drive(image, GATES[0], supply=None)["supply"] is None, "a token without a largest supply")
    text = table(image)
    path = HERE / "vectors.tsv"
    if "--write" in sys.argv[1:]:
        path.write_text(text, encoding="utf-8")
    S.require(path.read_text(encoding="utf-8") == text, "vectors.tsv")
    for case, (result, _) in zip(RATES, S.run_cases(image, "0x54c2af0", cases=RATES)):
        S.check_case(case, result)
    gates = [drive(image, gate) is not None for gate in GATES]
    base = levels(image)
    for address, was, new, label in CONTROLS:
        S.require(image.blob[image.offset(address)] == was, hex(address))
        changed = sum((drive(image, g, {address: new}) is not None) != one for g, one in zip(GATES, gates))
        S.require(changed, "control: " + label)
        print("control %#x %s: %d of %d gates change" % (address, label, changed, len(GATES)))
    for address, was, new, label in LEVEL_CONTROLS:
        S.require(image.blob[image.offset(address)] == was, hex(address))
        changed = sum(a != b for a, b in zip(levels(image, {address: new}), base))
        S.require(changed, "control: " + label)
        print("control %#x %s: %d of %d levels change" % (address, label, changed, len(LEVELS)))
    print("%d cases of the test in hl-node have its rates" % len(RATES))
    print("%d gates and %d levels equal vectors.tsv" % (len(GATES), len(LEVELS)))


if __name__ == "__main__":
    main()
