#!/usr/bin/env python3
"""Interpret node #115 0x3c18260 (current fee state reader) on fixed cases.

The shared offline interpreter tools/x86_115.py walks the pinned function bytes; the binary is
never executed. Only the map lookup 0x4716f00 is a boundary: the hook checks the table address
and key and returns the prepared entry (or null). Every output word is compared bit for bit
with the model mirrored in src/node115-fees/src/selection.rs (`current_state`), and each code
mutation below must change an output or stop the interpreter.
"""

import hashlib
import math
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
READER, READER_END = 0x3C18260, 0x3C18389
LOOKUP = 0x4716F00
SLOT = 0x64E6A50
CALL_SITES = (0x54C2C2B, 0x54C3F94)
TRACKER, ENTRY, USER, OUT = (x.HEAP_BASE + i * 0x200 for i in range(4))
# 16-byte operands of the two special-user tests (pcmpeqb at 0x3c18274, 0x3c18298, 0x3c182a0).
CONSTANTS = {0x453B70: b"\xff" * 4 + bytes(12), 0x455BB0: b"\xfe" * 4 + bytes(12), 0x4543C0: b"\xfe" * 16}
BASE = (0.00045, 0.00015, 0.0007, 0.0004)
ONE = 0x3FF0000000000000
STORED = {"active": 1, "rates": (0.0004, -0.00001, 0.0007, -0.00001), "level": 10_000.0 / 3.0,
          "date": 0, "trial": None, "factor": 0.75}
TRIAL = tuple(0.0001 * (i + 1) for i in range(8))
CASES = [
    ("special ff ignores a stored record", b"\xff" * 20, STORED),
    ("special fe ignores a stored record", b"\xfe" * 20, STORED),
    ("nineteen ff and one fe is not special", b"\xff" * 19 + b"\xfe", None),
    ("absent user reads the base default", b"\x11" * 20, None),
    ("inactive entry reads the base default", b"\x11" * 20, dict(STORED, active=0)),
    ("active entry is returned as stored", b"\x11" * 20, STORED),
    ("any nonzero active byte counts", b"\x22" * 20, dict(STORED, active=2)),
    ("trial date copies the trial values", b"\x11" * 20, dict(STORED, date=20_250, trial=TRIAL)),
    ("stored NaN, infinity and signed zero are copied", b"\x33" * 20,
     {"active": 1, "rates": (math.nan, -0.0, math.inf, -1e-300), "level": math.nan, "date": 0,
      "trial": None, "factor": -0.0}),
]
# (address, original byte, replacement): each must change an output on some case.
CONTROLS = [
    (0x3C1828D, 0x74, 0x75, "first special-user branch inverted"),
    (0x3C182B5, 0x74, 0x75, "second special-user branch inverted"),
    (0x3C182D0, 0x00, 0x01, "active byte compared with one"),
    (0x3C182D7, 0x08, 0x10, "stored rates read one word late"),
    (0x3C182E1, 0x28, 0x20, "stored level read from rate lane 3"),
    (0x3C182E4, 0x70, 0x6C, "trial date read four bytes early"),
    (0x3C182E7, 0x74, 0x75, "trial copy condition inverted"),
    (0x3C18325, 0x68, 0x70, "base rates read one word late"),
    (0x3C1834C, 0x3F, 0x40, "default factor 2.0 instead of 1.0"),
    (0x3C18357, 0x78, 0x70, "stored factor read from the trial date word"),
]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def expected(user, entry):
    """Mirror of selection::current_state as output words."""
    if user in (b"\xff" * 20, b"\xfe" * 20):
        return {"rates": (0, 0, 0, 0), "level": 0, "date": 0, "trial": None, "factor": 0}
    if entry is None or entry["active"] == 0:
        return {"rates": tuple(map(bits, BASE)), "level": 0, "date": 0, "trial": None, "factor": ONE}
    return {"rates": tuple(map(bits, entry["rates"])), "level": bits(entry["level"]),
            "date": entry["date"], "factor": bits(entry["factor"]),
            "trial": tuple(map(bits, entry["trial"])) if entry["date"] else None}


def interpret(machine, user, entry):
    memory = machine.memory
    memory.reset(0x800)
    memory.put_bytes(TRACKER + 0x68, struct.pack("<4d", *BASE))
    memory.put_bytes(USER, user)
    if entry is not None:
        memory.put_bytes(ENTRY, struct.pack("<Q4dd", entry["active"], *entry["rates"], entry["level"]))
        memory.put_bytes(ENTRY + 0x30, struct.pack("<8d", *(entry["trial"] or (0.0,) * 8)))
        memory.put_bytes(ENTRY + 0x70, struct.pack("<I", entry["date"]))
        memory.put_bytes(ENTRY + 0x78, struct.pack("<d", entry["factor"]))
    lookups = []

    def lookup(m):
        require(m.regs[x.RDI] == TRACKER + 0xB0, "lookup table is tracker +0xb0")
        require(memory.bytes_at(m.regs[x.RSI], 20) == user, "lookup key is the user")
        lookups.append(user)
        m.regs[x.RAX] = ENTRY if entry is not None else 0

    machine.calls[LOOKUP] = lookup
    require(machine.run(READER, {x.RDI: OUT, x.RSI: TRACKER, x.RDX: USER}) == OUT, "returns the output")
    date = memory.read(OUT + 0x68, 4)
    return {"rates": tuple(memory.read(OUT + 8 * i, 8) for i in range(4)),
            "level": memory.read(OUT + 0x20, 8), "date": date, "factor": memory.read(OUT + 0x70, 8),
            "trial": tuple(memory.read(OUT + 0x28 + 8 * i, 8) for i in range(8)) if date else None,
            }, lookups


def run_cases(image, patches=None):
    machine = x.Machine(image, patches)
    results = []
    for _, user, entry in CASES:
        try:
            results.append(interpret(machine, user, entry))
        except (x.Halt, ValueError) as error:
            results.append(("stopped", str(error)))
    return machine, results


def check(target=None):
    image = x.load_image(target or x.BINARY, SHA)
    require(image.exact_fde(READER) == (READER, READER_END), "reader FDE extent")
    require(image.relative()[SLOT] == READER, "slot 0x64e6a50 holds 0x3c18260")
    for site in CALL_SITES:
        raw = image.blob[image.offset(site):image.offset(site) + 6]
        require(raw[:2] == b"\xff\x15" and site + 6 + int.from_bytes(raw[2:], "little", signed=True) == SLOT,
                "selection calls the reader through 0x64e6a50 at %#x" % site)
    for address, data in CONSTANTS.items():
        require(image.blob[image.offset(address):image.offset(address) + 16] == data, "constant %#x" % address)
    machine, results = run_cases(image)
    for (label, user, entry), result in zip(CASES, results):
        require(result[0] != "stopped", "%s: %s" % (label, result))
        observed, lookups = result
        require(observed == expected(user, entry), "%s: %r" % (label, observed))
        special = user in (b"\xff" * 20, b"\xfe" * 20)
        require(lookups == ([] if special else [user]), "%s: lookup count" % label)
    rows = x.decode_range(image, READER, READER_END)
    visited = sum(row.va in machine.seen for row in rows)
    require(visited == len(rows), "every reader instruction is interpreted")
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(image.blob[image.offset(address)] == original, "control byte %#x" % address)
        _, mutated = run_cases(image, {address: replacement})
        require(mutated != results, "control not detected: " + label)
        detected.append(label)
    digest = hashlib.sha256(repr([r[0] for r in results]).encode()).hexdigest()
    return {"function": "%#x..%#x" % (READER, READER_END), "cases": len(CASES),
            "instructions_interpreted": "%d of %d" % (visited, len(rows)),
            "outputs_sha256": digest, "controls_detected": len(detected)}


if __name__ == "__main__":
    print(check())
