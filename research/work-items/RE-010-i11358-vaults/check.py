#!/usr/bin/env python3
"""Interpret the checks of `createVault` and `vaultTransfer`, and `vaultModify`, in node #115.

The captured program is never run. `tools/x86_115.py` reads its bytes as data.
Without arguments the result is compared with vectors.tsv. `--write` replaces that file.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

CREATE, TRANSFER, MODIFY = 0x2C3D6A0, 0x2C3F5E0, 0x2BDE430
H = X.HEAP_BASE
OUT, SIGNER, ACTION, NAME, VAULT, COST, WORD, NAMES, ROWS, HEAP, EXCHANGE = (
    H + at for at in (0x0, 0x400, 0x500, 0x700, 0x800, 0x900, 0x980, 0xA00, 0x1000, 0x3000, 0x8000))
DEX, HOOKS, READY, MAP = H + 0x7000, H + 0xF000, 0x64F01D8, 0xA18
STRIDE, OK, LIMIT, FEE = 0xD0, 0x1A2, 0x0CCCCCCCCCCCCCCC, 10_000_000_000
USER, LEADER, KEY, OTHER = (bytes([n] * 20) for n in (0xA0, 0xB0, 0xC0, 0xD0))
# A date of `chrono`: 1972, day 108, and the flags of the year.
DATE = 0XF686C1
# Pointers that the loader would fill in.
SLOTS = {0x64E0F78: 0x162A9A0, 0x64E0AA0: 0x16290D0}

# What can leave the balance, first deposit, most that the fee may be, name, names of the
# vaults, does a vault have the address
CREATIONS = [
    (FEE, 0, FEE, "abc", "", 0), (FEE - 1, 0, 0, "abc", "abc", 1),
    (FEE + 200, 200, FEE - 1, "abc", "abc", 1), (FEE + 199, 200, FEE, "abc", "", 0),
    (FEE + 200, 200, FEE, "abc", "", 0), (FEE + 200, 200, FEE, "aBc", "xyz,AbC", 1),
    (FEE + 200, 200, FEE, "aBc", "xyz,AbCd", 1), (FEE + 200, 200, LIMIT - 1, "aBc", "xyz,ab", 0),
]
# Seconds and nanoseconds of the last transfer and of now, amount, is it a deposit,
# does the signer have the address of a vault, the vault: none, open or closed
TRANSFERS = [
    ((10, 0), (10, 299_999_999), LIMIT, 1, 1, "none"), ((10, 0), (10, 300_000_000), LIMIT, 1, 1, "none"),
    ((9, 900_000_000), (10, 199_999_999), 0, 0, 0, "open"), ((9, 900_000_000), (10, 200_000_000), 0, 0, 0, "open"),
    ((11, 0), (10, 0), 0, 0, 0, "open"), ((0, 0), (10, 0), LIMIT - 1, 1, 1, "none"),
    ((0, 0), (10, 0), 4_999_999, 1, 0, "none"), ((0, 0), (10, 0), 4_999_999, 1, 0, "closed"),
    ((0, 0), (10, 0), 4_999_999, 1, 0, "open"), ((0, 0), (10, 0), 5_000_000, 1, 0, "open"),
    ((0, 0), (10, 0), 4_999_999, 0, 0, "closed"), ((0, 0), (10, 0), 4_999_999, 0, 0, "open"),
    ((0, 0), (10, 0), 0, 0, 0, "open"), ((0, 0), (10, 0), 1, 0, 1, "open"),
]
# Is there a vault, does the signer lead it, the two new flags. 2 is an absent one.
CHANGES = [(0, 1, 0, 1), (1, 0, 0, 1), (1, 1, 0, 0), (1, 1, 0, 1), (1, 1, 1, 0), (1, 1, 1, 1),
           (1, 1, 2, 1), (1, 1, 0, 2), (1, 1, 2, 2)]


def require(ok, what):
    if not ok:
        raise SystemExit("failed: %s" % what)


class Reached(Exception):
    pass


class Rig:
    def __init__(self, image, patches):
        self.m = X.Machine(image, patches)
        # `chrono` adds to the clock, and the map is searched, as in the target.
        self.m.real = frozenset((*SLOTS.values(), 0x24CD450))
        self.memory = self.m.memory
        self.memory.reset(0x10000)
        self.memory.put_bytes(H, bytes(0x10000))
        # A lazy value that is ready.
        self.memory.statics[READY] = 0
        for at, target in SLOTS.items():
            self.memory.statics[at] = target
        self.slot(0x64DF4A0, lambda mach: None)
        # `memcmp`, of equality and of order
        self.slot(0x64DF9F8, self.compare)
        self.slot(0x64DFB50, self.compare)
        self.m.calls[0x44E0810] = lambda mach: None
        self.w(EXCHANGE + 0x7C8, 8, DEX)
        self.w(EXCHANGE + 0x7D0, 8, 1)
        self.w(EXCHANGE + MAP, 8, 16)
        self.w(EXCHANGE + MAP + 8, 8, ROWS)

    def w(self, at, size, value):
        self.memory.write(at, size, value)

    def slot(self, at, hook):
        target = HOOKS + 16 * len(self.m.slots)
        self.memory.statics[at] = target
        self.m.slots[target] = hook

    @staticmethod
    def compare(mach):
        a, b = (mach.memory.bytes_at(mach.regs[r], mach.regs[X.RDX]) for r in (X.RDI, X.RSI))
        mach.regs[X.RAX] = ((a > b) - (a < b)) & X.MASK[4]

    def vaults(self, rows):
        """The ring at +0xa18: an address, then the vault at +0x18."""
        self.w(EXCHANGE + MAP + 24, 8, len(rows))
        for i, (key, leader, name, closed) in enumerate(sorted(rows)):
            at, text = ROWS + STRIDE * i, NAMES + 0x40 * i
            self.memory.put_bytes(at, key)
            self.memory.put_bytes(at + 0x18 + 0x8C, key)
            self.memory.put_bytes(at + 0x18 + 0xA0, leader)
            self.w(at + 0x18 + 0xB4, 1, closed)
            self.w(at + 0x18 + 0xB5, 1, 1)
            self.memory.put_bytes(text, name)
            self.w(at + 0x18 + 0x28, 8, text)
            self.w(at + 0x18 + 0x30, 8, len(name))

    def tag(self):
        return self.memory.read(OUT, 2)


def create(image, case, patches=None):
    """The tag of 0x2c3d6a0, or 0x1a2 if it gets to the new vault at 0x44ae320."""
    available, initial, most, name, names, known = case
    rig = Rig(image, patches)
    rows = [(bytes([i + 1] * 20), LEADER, text.encode(), 0) for i, text in enumerate(names.split(",")) if text]
    rig.vaults(rows + ([(KEY, LEADER, b"known", 0)] if known else []))
    for at, value in ((SIGNER, USER), (VAULT, KEY), (NAME, name.encode())):
        rig.memory.put_bytes(at, value)
    rig.w(COST, 8, initial)
    rig.w(COST + 8, 8, most)
    rig.w(ACTION + 0x58, 8, NAME)
    rig.w(ACTION + 0x60, 8, len(name))
    for at, value in ((0x68, SIGNER), (0x70, VAULT), (0x78, COST), (0x80, COST + 8), (0x88, WORD)):
        rig.w(ACTION + at, 8, value)

    def leaves(mach):
        require(mach.regs[X.RDI] == DEX and mach.memory.bytes_at(mach.regs[X.RSI], 20) == USER, "who pays")
        mach.regs[X.RAX] = available

    free = [HEAP]

    def lower(mach):
        text = mach.memory.bytes_at(mach.regs[X.RSI], mach.regs[X.RDX]).lower()
        mach.memory.put_bytes(free[0], text)
        for at, value in ((0, len(text)), (8, free[0]), (16, len(text))):
            mach.memory.write(mach.regs[X.RDI] + at, 8, value)
        free[0] += 0x40

    def new(_):
        raise Reached

    def entry(mach):
        # The address is in the map, or it is not.
        require((mach.regs[X.RSI], mach.memory.bytes_at(mach.regs[X.RDX], 20)) == (EXCHANGE + MAP, KEY), "new address")
        mach.memory.write(mach.regs[X.RDI], 4, known)

    rig.m.calls[0x2DB8950] = entry
    rig.slot(0x64E5078, leaves)
    rig.slot(0x64DF650, lower)
    rig.slot(0x64E7B90, new)
    try:
        rig.m.run(CREATE, {X.RDI: OUT, X.RSI: ACTION, X.RDX: EXCHANGE})
    except Reached:
        return OK
    return rig.tag()


def transfer(image, case, patches=None):
    """The tag of 0x2c3f5e0, or 0x1a2 if it finds the vault again for the move; and the clock."""
    last, now, amount, deposit, vault_signs, target = case
    rig = Rig(image, patches)
    rows = [] if target == "none" else [(KEY, LEADER, b"", int(target == "closed"))]
    rig.vaults(rows + ([(USER, LEADER, b"", 0)] if vault_signs else []))
    rig.memory.put_bytes(SIGNER, USER)
    rig.w(ACTION, 8, amount)
    rig.memory.put_bytes(ACTION + 8, KEY)
    rig.w(ACTION + 0x1C, 1, deposit)
    for at, (seconds, nanos) in ((0x60, now), (0x42A0, last)):
        for offset, value in ((0, DATE), (4, seconds), (8, nanos)):
            rig.w(EXCHANGE + at + offset, 4, value)

    def move(mach):
        require(mach.memory.bytes_at(mach.regs[X.RSI], 20) == KEY, "the vault")
        raise Reached

    rig.m.calls[0x2DCFB60] = move
    try:
        rig.m.run(TRANSFER, {X.RDI: OUT, X.RSI: SIGNER, X.RDX: ACTION, X.RCX: EXCHANGE})
        tag = rig.tag()
    except Reached:
        tag = OK
    clock = tuple(rig.memory.read(EXCHANGE + 0x42A4 + at, 4) for at in (0, 4))
    require(clock in (last, now), "the clock")
    return tag, int(clock == now)


def modify(image, case, patches=None):
    """The tag of 0x2bde430, and the bytes at +0xb5 and +0xb6."""
    known, leads, deposits, closes = case
    rig = Rig(image, patches)
    rig.vaults([(KEY, USER if leads else LEADER, b"", 0)] if known else [])
    rig.memory.put_bytes(SIGNER, USER)
    rig.memory.put_bytes(ACTION, bytes([deposits, closes]) + KEY)
    rig.m.run(MODIFY, {X.RDI: OUT, X.RSI: EXCHANGE, X.RDX: SIGNER, X.RCX: ACTION})
    return rig.tag(), *(rig.memory.read(ROWS + 0x18 + at, 1) for at in (0xB5, 0xB6))


def table(image):
    out = ["kind\tavailable\tinitial\tmost\tname\tnames\tknown\ttag"]
    for case in CREATIONS:
        out.append("\t".join(map(str, ("create", *case, "%x" % create(image, case)))))
    out.append("kind\tlast\tnow\tamount\tis_deposit\tvault_signs\tvault\ttag\tclock_moves")
    for case in TRANSFERS:
        tag, moves = transfer(image, case)
        times = ["%d.%09d" % time for time in case[:2]]
        out.append("\t".join(map(str, ("transfer", *times, *case[2:], "%x" % tag, moves))))
    out.append("kind\tknown\tleads\tdeposits\tcloses\ttag\tb5\tb6")
    for case in CHANGES:
        tag, *flags = modify(image, case)
        out.append("\t".join(map(str, ("modify", *case, "%x" % tag, *flags))))
    return "\n".join(out) + "\n"


# Address, byte of the target, other byte, what it changes
CREATE_CONTROLS = [
    (0x2C3D849, 0x0F83, 0x0F87, "first deposit and fee"),
    (0x2C3D8F9, 0x0F83, 0x0F82, "the most that the fee may be"),
    (0x2C3DAA2, 0x0F84, 0x0F85, "a name that is taken"),
    (0x2C3DB33, 0x75, 0x74, "an address that is taken"),
]
TRANSFER_CONTROLS = [
    (0x2C3F7C9, 0x0F82, 0x0F86, "the wait of 300 ms"),
    (0x2C3F844, 0x0F87, 0x0F83, "the largest amount"),
    (0x2C3FCE7, 0x74, 0x75, "a closed vault"),
    (0x2C3FD07, 0x0F93, 0x0F97, "the least deposit"),
]
MODIFY_CONTROLS = [
    (0x2BDE5C6, 0x75, 0x74, "who leads the vault"),
    (0x2BDE628, 0xB6, 0xB5, "where the second flag goes"),
]
# What `spotSend` does with a vault as the destination.
ANCHORS = {
    0x2BFD521: "483b86180a0000",  # cmp rax, [rsi + 0xa18], the map of vaults
    0x2BFD632: "e819fe8cff",  # call 0x24cd450, the search in it
    0x2BFD63A: "751e",  # jne 0x2bfd65a, if it is not there
    0x2BFD63C: "e99c010000",  # jmp 0x2bfd7dd
    0x2BFD7DD: "66bb1c00",  # mov bx, 0x1c
}


def controls(image, rows, run, cases):
    want = [run(image, case) for case in cases]
    for at, old, new, what in rows:
        size = 2 if old > 0xFF else 1
        start = image.offset(at)
        require(image.blob[start:start + size] == old.to_bytes(size, "big"), "bytes of %s" % what)
        got = []
        for case in cases:
            try:
                got.append(run(image, case, {at + size - 1: new & 0xFF}))
            except (X.Halt, X.EvidenceError, SystemExit) as error:
                got.append(str(error))
        changed = sum(a != b for a, b in zip(want, got))
        require(changed, "a control for %s" % what)
        print("control: %s at 0x%x changes %d of %d rows" % (what, at, changed, len(cases)))


def main():
    image = X.load_image()
    for entry in (CREATE, TRANSFER, MODIFY):
        require(image.exact_fde(entry)[0] == entry, "a function")
    text = table(image)
    path = HERE / "vectors.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == text, "vectors.tsv")
    print("%d creations, %d transfers, %d changes" % (len(CREATIONS), len(TRANSFERS), len(CHANGES)))
    controls(image, CREATE_CONTROLS, create, CREATIONS)
    controls(image, TRANSFER_CONTROLS, transfer, TRANSFERS)
    controls(image, MODIFY_CONTROLS, modify, CHANGES)
    for at, code in ANCHORS.items():
        start = image.offset(at)
        require(image.blob[start:start + len(code) // 2].hex() == code, "code at 0x%x" % at)
    print("%d anchors in spotSend match" % len(ANCHORS))


if __name__ == "__main__":
    main()
