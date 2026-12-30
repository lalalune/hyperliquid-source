#!/usr/bin/env python3
"""Interpret the checks of `createSubAccount` and `subAccountTransfer` in node #115,
and find what reads the tables of sub-accounts.

The captured program is never run. `tools/x86_115.py` reads its bytes as data.
Without arguments the result is compared with vectors.tsv. `--write` replaces that file.
"""
import re
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

KNOWN = HERE.parent / "RE-010-node115-sub-account-handlers/addresses.txt"
ADMIT, TRANSFER = 0x366A620, 0x2C007E0
H = X.HEAP_BASE
OUT, EXCHANGE, SIGNER, ACTION, LABEL, TIME, ROWS, INDEX, DEX, ALLOC = (
    H + at for at in (0x0, 0x1000, 0x6000, 0x6100, 0x6200, 0x6300, 0x6400, 0x6800, 0x7000, 0x8000))
HOOKS, READY = H + 0x9000, 0x64F01D8
OK, LIMIT = 0x1A2, 0x0CCCCCCCCCCCCCCC
OWNER, OTHER, CHILD = (bytes([n] * 20) for n in (0xA0, 0xB0, 0xC0))

# Volume, number of sub-accounts, is the address in the index, length of the name
CREATE = [
    (9_999_999, 0, 1, 101),
    (9_999_999, 10, 0, 1),
    (10_000_000, 0, 0, 1),
    (10_000_000, 9, 0, 1),
    (10_000_000, 10, 1, 101),
    (9_999_999_999, 10, 0, 1),
    (10_000_000_000, 10, 0, 1),
    (10_000_000_000, 11, 0, 1),
    (699_999_999_999, 79, 0, 1),
    (700_000_000_000, 79, 0, 1),
    (700_000_000_000, 80, 0, 1),
    (2**64 - 1, 80, 0, 1),
    (10_000_000, 1, 1, 101),
    (10_000_000, 1, 0, 101),
    (10_000_000, 1, 0, 100),
]
# Amount, is it a deposit, who owns the sub-account, what can leave the sender
TRANSFERS = [
    (LIMIT, 1, "none", 2**63), (LIMIT, 0, "owner", 2**63), (0, 1, "none", 0), (0, 0, "owner", 9),
    (5, 1, "none", 9), (5, 0, "none", 9), (5, 1, "other", 9), (5, 0, "other", 9),
    (5, 1, "owner", 4), (5, 0, "owner", 4), (5, 1, "owner", 5), (5, 0, "owner", 5),
    (19_999, 1, "owner", 20_000), (LIMIT - 1, 0, "owner", LIMIT - 1),
]
DAY = 86_400_000
START = 1_735_689_600_000
ADDRESSES = [(OWNER, n, START) for n in (0, 1)]
ADDRESSES += [(OWNER, n, START + 1_000) for n in range(2, 10)]
ADDRESSES += [(OWNER, 0, START + DAY + 60_000)]


def require(ok, what):
    if not ok:
        raise SystemExit("failed: %s" % what)


def keccak(data):
    """Keccak-256 with the first padding, of fewer than 2^64 bytes."""
    rotate = lambda v, n: (v << n | v >> (64 - n)) & X.MASK[8] if n else v  # noqa: E731
    state, rate = [0] * 25, 136
    data += b"\1" + bytes(-(len(data) + 1) % rate)
    data = data[:-1] + bytes([data[-1] | 0x80])
    for at in range(0, len(data), rate):
        for i, word in enumerate(struct.unpack_from("<17Q", data, at)):
            state[i] ^= word
        lfsr = 1
        for _ in range(24):
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
            state = [v ^ c[(i % 5 + 4) % 5] ^ rotate(c[(i % 5 + 1) % 5], 1) for i, v in enumerate(state)]
            x, y, held = 1, 0, state[1]
            for t in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                held, state[x + 5 * y] = state[x + 5 * y], rotate(held, (t + 1) * (t + 2) // 2 % 64)
            state = [v ^ (~state[i // 5 * 5 + (i + 1) % 5] & state[i // 5 * 5 + (i + 2) % 5]) & X.MASK[8]
                     for i, v in enumerate(state)]
            for j in range(7):
                if lfsr & 1:
                    state[0] ^= 1 << (1 << j) - 1
                lfsr = lfsr << 1 ^ (0x171 if lfsr & 0x80 else 0)
    return struct.pack("<4Q", *state[:4])


def derive(owner, count, ms):
    """0x44e8140 and 0x366aee9, as read in RE-010-node115-sub-account-handlers."""
    word = lambda n: n.to_bytes(32, "big")  # noqa: E731
    label = b"createSubAccount"
    data = word(128) + owner.rjust(32, b"\0") + word(count) + word(ms) + word(len(label)) + label.ljust(32, b"\0")
    return data, keccak(data)[:20]


class Reached(Exception):
    pass


def machine(image, patches):
    m = X.Machine(image, patches)
    m.memory.reset(0x10000)
    m.memory.put_bytes(H, bytes(0x10000))
    # A lazy value that is ready, and the release of a buffer.
    m.memory.statics[READY] = 0
    slot(m, 0x64DF4A0, lambda mach: None)
    return m


def slot(m, at, hook):
    target = HOOKS + 16 * len(m.slots)
    m.memory.statics[at] = target
    m.slots[target] = hook


def index(m, at, owner):
    """An index of one row: hash, key, owner."""
    rows = b"" if owner is None else bytes(8) + CHILD + owner
    m.memory.put_bytes(INDEX, rows)
    m.memory.write(at + 8, 8, INDEX)
    m.memory.write(at + 16, 8, int(owner is not None))


def admit(image, case, patches=None):
    """The tag of 0x366a620, or 0x1a2 if it gets to the check of the name."""
    volume, count, known, length = case
    m = machine(image, patches)
    w = m.memory.write
    index(m, EXCHANGE + 0x48, OTHER if known else None)
    w(ROWS + 16, 8, count)
    m.memory.put_bytes(SIGNER, OWNER)
    w(LABEL + 16, 8, length)
    w(LABEL + 8, 8, ALLOC)

    def children(mach):
        require((mach.regs[X.RDI], mach.regs[X.RSI]) == (EXCHANGE, SIGNER), "rows of the signer")
        mach.regs[X.RAX] = ROWS if count else 0

    def address(mach):
        args = [mach.regs[r] for r in (X.RSI, X.RCX)]
        require(args == [EXCHANGE, TIME] and mach.memory.bytes_at(mach.regs[X.RDX], 20) == OWNER, "address")
        mach.memory.write(mach.regs[X.RDI], 2, OK)
        mach.memory.put_bytes(mach.regs[X.RDI] + 2, CHILD)

    def name(_):
        raise Reached

    m.calls[0x4716880] = children
    slot(m, 0x64E6A40, address)
    m.calls[0x366B350] = name
    try:
        m.run(ADMIT, {X.RDI: OUT, X.RSI: EXCHANGE, X.RDX: SIGNER, X.RCX: LABEL, X.R8: volume, X.R9: TIME})
    except Reached:
        return OK
    tag = m.memory.read(OUT, 2)
    if tag == 0xEC:
        require(m.memory.read(OUT + 8, 8) == X.to_bits(volume / 100), "the reported volume")
    if tag == 0xE7:
        require(m.memory.bytes_at(OUT + 2, 20) == CHILD, "the reported address")
    return tag


def transfer(image, case, patches=None):
    """Tag, sender and receiver of 0x2c007e0, and the debits and credits."""
    amount, deposit, owner, available = case
    m = machine(image, patches)
    w = m.memory.write
    index(m, EXCHANGE + 0x3CA0, {"none": None, "owner": OWNER, "other": OTHER}[owner])
    m.memory.put_bytes(SIGNER, OWNER)
    w(ACTION, 8, amount)
    m.memory.put_bytes(ACTION + 8, CHILD)
    w(ACTION + 0x1C, 1, deposit)
    w(EXCHANGE + 0x7C8, 8, DEX)
    w(EXCHANGE + 0x7D0, 8, 1)
    moves = []
    user = lambda mach, reg=X.RSI: mach.memory.bytes_at(mach.regs[reg], 20)  # noqa: E731
    signed = lambda mach: (mach.regs[X.RDX] ^ 1 << 63) - (1 << 63)  # noqa: E731

    def leaves(mach):
        require(mach.regs[X.RDI] == DEX, "the first DEX")
        moves.append(("ask", user(mach)))
        mach.regs[X.RAX] = available

    def note(kind):
        return lambda mach: moves.append((kind, user(mach), signed(mach)))

    def alloc(mach):
        mach.regs[X.RAX] = ALLOC

    def copy(mach):
        mach.memory.copy(mach.regs[X.RDI], mach.regs[X.RSI], mach.regs[X.RDX])

    m.calls[0x44E0810] = lambda mach: None
    slot(m, 0x64E5078, leaves)
    slot(m, 0x64E7170, note("debit"))
    m.calls[0x4472EA0] = note("credit")
    m.calls[0x2A8A8E0] = note("counter")
    slot(m, 0x64DF480, alloc)
    slot(m, 0x64DF508, copy)
    slot(m, 0x64E6AD0, lambda mach: None)
    m.run(TRANSFER, {X.RDI: OUT, X.RSI: EXCHANGE, X.RDX: SIGNER, X.RCX: ACTION})
    tag = m.memory.read(OUT, 2)
    ends = [CHILD, OWNER] if not deposit else [OWNER, CHILD]
    if tag == 0xE9:
        require([m.memory.bytes_at(OUT + at, 20) for at in (2, 22)] == ends, "the reported ends")
    asked = [("ask", ends[0])]
    done = asked + [("debit", ends[0], amount), ("credit", ends[1], amount),
                    ("counter", ends[0], -amount), ("counter", ends[1], amount)]
    return tag, {OK: moves == done, 0x34: moves == asked}.get(tag, moves == [])


def readers(image):
    """Functions with an operand at +0x3c58 or +0x3ca0 of a register."""
    start, text = image.text_bytes()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = {}
    for field in (0x3C58, 0x3CA0):
        seen = {}
        for hit in re.finditer(re.escape(struct.pack("<i", field)), text):
            try:
                low, high = image.fde(start + hit.start())[:2]
            except X.EvidenceError:
                continue
            seen.setdefault((low, high), []).append(start + hit.start())
        out[field] = set()
        for (low, high), hits in seen.items():
            code = text[low - start:high - start]
            for row in md.disasm(code, low):
                if hex(field) in row.op_str and "rsp" not in row.op_str and any(
                        row.address < at < row.address + row.size for at in hits):
                    out[field].add(low)
    return out


def table(image):
    out = ["kind\tvolume\tsub_accounts\tknown\tname_bytes\ttag"]
    for case in CREATE:
        out.append("\t".join(map(str, ("create", *case, "%x" % admit(image, case)))))
    out.append("kind\tamount\tis_deposit\towner\tavailable\ttag")
    for case in TRANSFERS:
        tag, moved = transfer(image, case)
        require(moved, "moves of %r" % (case,))
        out.append("\t".join(map(str, ("transfer", *case, "%x" % tag))))
    out.append("kind\towner\tsub_accounts\ttime_ms\taddress")
    for owner, count, ms in ADDRESSES:
        out.append("address\t%s\t%d\t%d\t%s" % (owner.hex(), count, ms, derive(owner, count, ms)[1].hex()))
    return "\n".join(out) + "\n"


# Address, byte of the target, other byte, what it changes
ADMIT_CONTROLS = [
    (0x366A641, 0x73, 0x77, "the least volume"),
    (0x366A69C + 3, 0x46, 0x45, "the most that volume adds"),
    (0x366A6A9 + 3, 0x0A, 0x0B, "what each owner may have"),
    (0x366A895 + 3, 0x65, 0x64, "the longest name"),
]
TRANSFER_CONTROLS = [
    (0x2C00801 + 1, 0x83, 0x87, "the largest amount"),
    (0x2C00829, 0x84, 0x30, "the direction"),
    (0x2C00996, 0x74, 0x75, "the owner"),
    (0x2C00ABF, 0x73, 0x77, "all that can leave"),
]


def controls(image, rows, run, cases):
    want = [run(image, case) for case in cases]
    for at, old, new, what in rows:
        require(image.blob[image.offset(at)] == old, "byte of %s" % what)
        got = []
        for case in cases:
            try:
                got.append(run(image, case, {at: new}))
            except (X.Halt, X.EvidenceError, SystemExit) as error:
                got.append(str(error))
        changed = sum(a != b for a, b in zip(want, got))
        require(changed, "a control for %s" % what)
        print("control: %s at 0x%x changes %d of %d rows" % (what, at, changed, len(cases)))


def main():
    image = X.load_image()
    for entry in (ADMIT, TRANSFER):
        require(image.exact_fde(entry)[0] == entry, "a function")
    known = [line.split() for line in KNOWN.read_text(encoding="utf-8").splitlines()]
    for owner, count, days, seconds, nanos, data, digest in known:
        ms = max(0, ((int(days) - 719_163) * 86_400 + int(seconds)) * 1000 + int(nanos) // 10**6)
        require(derive(bytes.fromhex(owner), int(count), ms) == (bytes.fromhex(data), bytes.fromhex(digest)[:20]),
                "an earlier address")
    print("%d earlier addresses agree" % len(known))
    text = table(image)
    path = HERE / "vectors.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text, encoding="utf-8")
    require(path.read_text(encoding="utf-8") == text, "vectors.tsv")
    print("%d creations, %d transfers, %d addresses" % (len(CREATE), len(TRANSFERS), len(ADDRESSES)))
    controls(image, ADMIT_CONTROLS, admit, CREATE)
    controls(image, TRANSFER_CONTROLS, transfer, TRANSFERS)
    found = readers(image)
    want = {}
    for line in (HERE / "readers.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        field, entry = line.split("\t")[:2]
        want.setdefault(int(field, 16), set()).add(int(entry, 16))
    for field, entries in want.items():
        require(entries <= found[field], "readers of +0x%x" % field)
        print("+0x%x: %d functions name it, %d of them in readers.tsv" % (field, len(found[field]), len(entries)))


if __name__ == "__main__":
    main()
