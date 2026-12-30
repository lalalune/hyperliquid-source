#!/usr/bin/env python3
"""Interpret the #115 reader and writers of the `delegations` reply on constructed state.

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
sys.path.insert(0, str(ROOT / "research/work-items/RE-015-node115-info-api-behavior-emulation"))
import x86_115 as X  # noqa: E402
from emulate import bind_slot, make_serde_machine  # noqa: E402

READER, FIND, COLLECT = 0x2B7C2B0, 0x4551930, 0x23646E0
REPLY, LIST, ROW, NULL_REPLY = 0x2EFBF90, 0x2EB7600, 0x2ED8120, 0x2EFB430
GROW_ROWS = 0x231E050
SLOT_MEMCMP, SLOT_ALLOC = 0x64DFB50, 0x64DF480
USER = bytes([7]) * 20
EPOCH = 719163


def date_word(days):
    """The packed date of chrono, from days since year 0."""
    date = datetime.date.fromordinal(days)
    return date.year << 13 | date.timetuple().tm_yday << 4


def u64(value):
    return struct.pack("<Q", value)


# name, decimals of the native token or None, capacity, first slot, rows of
# (first byte of the validator, wei, day, second, nanosecond). One row is 48 bytes.
CASES = [
    ("no native token", None, 4, 0, [(1, 5, EPOCH, 0, 0)]),
    ("no entry", 8, 4, 0, []),
    ("one row", 8, 4, 0, [(1, 123456789, 739252, 3661, 5_999_999)]),
    ("wrapped ring", 3, 4, 3, [(1, 123, EPOCH, 1, 0), (2, 500, EPOCH + 1, 0, 0), (9, 1, 730485, 86399, 999_999_999)]),
    ("before 1970", 5, 4, 0, [(1, 0, EPOCH - 1, 86399, 999_000_000), (2, 1, 1, 0, 0), (3, 7, EPOCH, 0, 0)]),
    ("leap second", 0, 4, 0, [(1, 2**64 - 1, 736329, 86399, 1_500_000_000)]),
    ("18 decimals", 18, 8, 0, [(i, 10**18 + 5 * 10**i, 750000 + i, i, i * 1_000_000) for i in range(1, 9)]),
]


def reply(image, case, patches=None):
    _, decimals, capacity, head, rows = case
    m, alloc, ser, _, finish = make_serde_machine(image, patches)

    def memcmp(mach):
        left, right = (mach.memory.bytes_at(mach.regs[r], mach.regs[X.RDX]) for r in (X.RDI, X.RSI))
        mach.regs[X.RAX] = ((left > right) - (left < right)) & 0xFFFFFFFF

    def grow(mach):
        # The vector {capacity, pointer, length} of 40-byte rows.
        vec, used = mach.regs[X.RDI], mach.regs[X.RSI]
        old, new = mach.memory.read(vec + 8, 8), alloc(40 * 2 * used)
        mach.memory.copy(new, old, 40 * used)
        mach.memory.put_bytes(vec, u64(2 * used) + u64(new))

    bind_slot(m, SLOT_MEMCMP, memcmp, 1)
    bind_slot(m, SLOT_ALLOC, lambda mach: mach.regs.__setitem__(X.RAX, alloc(mach.regs[X.RDI])), 2)
    m.calls[GROW_ROWS] = grow
    m.real = frozenset((FIND, COLLECT, ROW))

    state, tokens, out, user = alloc(0x1B00), alloc(3 * 0x158), alloc(24), alloc(20)
    m.memory.put_bytes(state, bytes(0x1B00))
    m.memory.put_bytes(tokens, bytes([99]) * (3 * 0x158))
    m.memory.put_bytes(user, USER)
    if decimals is not None:
        m.memory.put_bytes(state + 0x80, struct.pack("<IIQ", 1, 0, 2))
        m.memory.write(tokens + 2 * 0x158 + 0x49, 1, decimals)
    m.memory.put_bytes(state + 0xB0, u64(tokens) + u64(3))
    ring = alloc(capacity * 0x30)
    for at, (validator, wei, day, second, nano) in enumerate(rows):
        row = bytes([validator]) * 20 + bytes(4) + struct.pack("<QIII", wei, date_word(day), second, nano) + bytes(4)
        m.memory.put_bytes(ring + (head + at) % capacity * 0x30, row)
    # Two entries. The other user has one row that must not be shown.
    other = alloc(0x30)
    m.memory.put_bytes(other, bytes([0xEE]) * 0x30)
    entries = alloc(2 * 0x38)
    maps = [(bytes([6]) * 20, (1, other, 0, 1))]
    if rows:
        maps.append((USER, (capacity, ring, head, len(rows))))
    for at, (key, inner) in enumerate(maps):
        m.memory.put_bytes(entries + at * 0x38, key + bytes(4) + b"".join(map(u64, inner)))
    m.memory.put_bytes(state + 0x19E8, b"".join(map(u64, (2, entries, 0, len(maps)))))

    m.run(READER, {X.RDI: out, X.RSI: state, X.RDX: user})
    m.run(LIST, {X.RDI: ser, X.RSI: out})
    return finish()


# Direct calls from the request arm to the reader, and from the reply arm to the writers.
CALLS = [
    (0x2A37F05, READER), (0x2A380A5, READER), (0x2B7C391, FIND), (0x2B7C496, COLLECT),
    (0x2F00DC3, REPLY), (0x2EFBFE1, LIST), (0x2EB7641, ROW), (0x2EB7686, ROW),
    (0x2F010D4, NULL_REPLY),
]


def main():
    image = X.load_image()
    for site, target in CALLS:
        code = image.blob[image.offset(site):image.offset(site) + 5]
        assert code[0] == 0xE8 and site + 5 + struct.unpack("<i", code[1:])[0] == target, hex(site)
    # `fileSnapshot` has a fixed reply: `mov dword ptr [rax], "null"`, with length 4.
    at = image.offset(0x2EFB454)
    assert image.blob[at:at + 6] == b"\xc7\x00null"

    lines = ["name\tdecimals\trows\treply"]
    for case in CASES:
        name, decimals, _, _, rows = case
        text = ";".join(",".join(map(str, row)) for row in rows)
        lines.append(f"{name}\t{'-' if decimals is None else decimals}\t{text}\t{reply(image, case)}")
    result = "\n".join(lines) + "\n"
    if "--write" in sys.argv:
        (HERE / "vectors.tsv").write_text(result, encoding="utf-8")
    assert (HERE / "vectors.tsv").read_text(encoding="utf-8") == result, "vectors.tsv differs"
    print(result, end="")

    # A changed instruction has to change the reply: the native token check, the native token
    # decimals, the length of the 1970 offset, and the clamp at zero.
    for va, byte in [(0x2B7C2C5, 2), (0x236478F, 0x48), (0x2364823, 0xC4), (0x2364852, 0x4E)]:
        changed = 0
        for case in CASES:
            try:
                changed += reply(image, case, {va: byte}) != reply(image, case)
            except (X.Halt, X.EvidenceError):
                changed += 1
        assert changed, f"control {va:#x} had no effect"
        print(f"control {va:#x}: {changed} of {len(CASES)} replies change")


if __name__ == "__main__":
    main()
