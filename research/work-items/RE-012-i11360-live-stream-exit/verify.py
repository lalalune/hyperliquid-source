#!/usr/bin/env python3
"""RE-012 #11360: when a failed live stream ends the #115 process.

    python3 -B verify.py               # rerun and compare with cases.tsv, then the byte patches
    python3 -B verify.py --write       # rewrite cases.tsv

The pinned ELF is read as data by tools/x86_115.py and never executed.
"""
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))

import x86_115 as X  # noqa: E402

STARTUP, SPAWN, NAMED_OR_NOT = 0x2AF0660, 0x5A81ED0, 0x15D6EF0
JOIN, WATCHED, PLAIN = 0x2AF45F0, 0x15D6730, 0x15CA9E0
ALLOC, MEMCPY = 0x6355830, 0x64DF508
HEAP = X.HEAP_BASE

# The flag's way from the startup future to `esi` of SPAWN, and the other startup's 0.
CARRY = [
    (0x2AF0709, "c6832811000001", "mode 2: byte 0x1100 of the join future = 1"),
    (0x2AF071D, "4c8d7328", "the join future is at 0x28"),
    (0x2B42406, "c6835011000000", "run-validator: byte 0x1100 of the join future = 0"),
    (0x2B4241A, "4c8d6b50", "the join future is at 0x50"),
    (0x2AF4640, "f30f7e8300110000", "load it"),
    (0x2AF4658, "660f7e8303110000", "keep it at 0x1103"),
    (0x2AF46D0, "0fb68b03110000", "load it"),
    (0x2AF46FD, "888b8f000000", "store at 0x8f"),
    (0x2AF4755, "888b88000000", "store at 0x88"),
    (0x2AF5ACB, "0fb68388000000", "load it"),
    (0x2AF5AEB, "0fb6f0", "second argument of 0x5a81ed0"),
]
CONTROLS = [  # name, address, old, new
    ("startup_flag", 0x2AF0709, "c6832811000001", "c6832811000000"),
    ("name_select", 0x5A81FFE, "4c0f45f0", "4c0f44f0"),
    ("round_limit", 0x5A883A1, "4881fa31750000", "4881fa32750000"),
    ("fork_word", 0x5A874C6, "483bb308010000", "483bb300010000"),
]


class Stop(Exception):
    pass


def load():
    blob = X.BINARY.read_bytes()
    if hashlib.sha256(blob).hexdigest() != X.SHA256:
        raise X.EvidenceError("target digest")
    image = X.Image(blob)
    memory = bytearray(blob)
    for slot, target in image.relative().items():
        struct.pack_into("<Q", memory, image.offset(slot), target)
    image.blob = bytes(memory)
    return image


def machine(image, patches):
    m = X.Machine(image, patches)
    m.memory.reset()
    cursor = [HEAP + 0x20000]

    def alloc(m):
        m.regs[X.RAX], cursor[0] = cursor[0], cursor[0] + m.regs[X.RDI] + 63 & ~15

    def copy(m):
        m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    m.memory.statics = {MEMCPY: 0xF0000000, 0x64F03D8: 0}  # observer Once already complete
    m.slots.update({ALLOC: alloc, 0xF0000000: copy})
    return m


def startup(image, mode, patches=None):
    """State 0 of the startup future up to the call of the join future: its flag byte."""
    m = machine(image, patches)
    state = HEAP + 0x1000
    m.memory.put_bytes(state, bytes(0x2000))
    m.memory.write(state, 1, mode)
    m.memory.write(state + 0x10, 8, HEAP + 0x100)
    m.memory.write(HEAP + 0x100, 8, HEAP + 0x200)
    m.memory.write(HEAP + 0x200, 8, 1)

    def join(m):
        raise Stop(m.memory.read(m.regs[X.RSI] + 0x1100, 1))
    m.calls[JOIN] = join
    try:
        m.run(STARTUP, {X.RDI: HEAP + 0x8000, X.RSI: state, X.RDX: HEAP + 0x300})
    except Stop as stop:
        return stop.args[0]


def spawn(image, flag, patches=None):
    """The two tasks SPAWN starts: (launcher, name, poll function)."""
    m = machine(image, patches)
    m.real = frozenset((NAMED_OR_NOT,))
    tasks = []
    counter = HEAP + 0x100
    m.memory.write(counter, 8, 1)
    config = HEAP + 0x1000
    m.memory.put_bytes(config, bytes(0x200))
    m.memory.write(config + 0xF0, 8, counter)

    def poll(vtable):
        return "%#x" % m.memory.read(vtable + 24, 8)

    def watched(m):
        name = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RSI]).decode()
        tasks.append("watched,%s,%s" % (name, poll(m.regs[X.R8])))

    def plain(m):
        tasks.append("plain,-,%s" % poll(m.regs[X.RSI]))
        header = HEAP + 0x400
        m.memory.write(header, 8, 0xCC)
        m.regs[X.RAX] = header
    m.calls.update({WATCHED: watched, PLAIN: plain})
    m.run(SPAWN, {X.RDI: config, X.RSI: flag, X.RDX: counter, X.RCX: HEAP + 0x600, X.R8: counter})
    return ";".join(tasks)


def branch(image, start, ends, regs, words, patches=None):
    """Interpret from `start` to one of `ends`; returns the machine and the end reached."""
    m = machine(image, patches)
    m.regs = [X.POISON] * 16
    m.regs[X.RSP] = X.STACK_TOP - 0x4000
    for reg, value in regs.items():
        m.regs[reg] = value
    for at, value in words.items():
        m.memory.write(at, 8, value)
    pc = start
    for _ in range(40):
        if pc in ends:
            return m, pc
        pc = m.step(X.decode(m.read_code, pc))
    raise X.Halt("no end reached")


def gap(image, target, first, patches=None):
    regs = {X.R15: HEAP, X.R14: HEAP + 8}
    _, end = branch(image, 0x5A88391, (0x5A88D17, 0x5A883B4), regs, {HEAP: target, HEAP + 8: first}, patches)
    return "panic" if end == 0x5A88D17 else "query"


def fork(image, incoming, expected, patches=None):
    regs = {X.RDI: incoming[0], X.RSI: incoming[1], X.RBX: HEAP}
    words = {HEAP + 0x100: expected[0], HEAP + 0x108: expected[1]}
    _, end = branch(image, 0x5A874B9, (0x5A88AFF, 0x5A874D3), regs, words, patches)
    return "panic" if end == 0x5A88AFF else "same"


def location(image, at):
    path, size, line, column = struct.unpack_from("<QQII", image.blob, image.offset(at))
    text = image.blob[image.offset(path):][:size].decode()
    return "%s:%d:%d" % (text, line, column)


def panics(image):
    """Arguments of the two cold calls."""
    m, _ = branch(image, 0x5A88D17, (0x5A88D2F,), {X.RBP: 0}, {})
    text = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RSI] >> 1).decode()
    if not m.regs[X.RSI] & 1:
        raise X.EvidenceError("not a plain text")
    yield "gap", text, location(image, m.regs[X.RDX])
    m, _ = branch(image, 0x5A88AFF, (0x5A88B19,), {X.RBX: HEAP}, {})
    left, right = m.regs[X.RSI] - m.regs[X.RSP], m.regs[X.RDX] - HEAP
    if (m.regs[X.RDI], m.regs[X.RCX], left, right) != (0, 0, 0x1420, 0x100):
        raise X.EvidenceError("assertion arguments")
    names = [image.blob[image.offset(at):][:size].decode() for at, size in ((0x458DD0, 8), (0x916940, 7), (0x9160FF, 5))]
    yield "fork", "left == right, %s { %s, %s }" % tuple(names), location(image, m.regs[X.R9])


def cases(image, patches=None):
    rows = [("startup", "mode 2", startup(image, 2, patches))]
    rows += [("spawn", "flag %d" % flag, spawn(image, flag, patches)) for flag in (0, 1)]
    top = (1 << 64) - 1
    for target, first in ((1, 1), (30_000, 1), (30_001, 1), (30_002, 1), (1, 2), (top, top - 30_000), (top, 0)):
        rows.append(("gap", "%d-%d" % (first, target), gap(image, target, first, patches)))
    for pair in ((1, 0), (2, 0), (1, 7), (0, 1)):
        rows.append(("fork", "%d,%d against 1,0" % pair, fork(image, pair, (1, 0), patches)))
    return rows


def main():
    image = load()
    for va, raw, what in CARRY + [(va, old, name) for name, va, old, _ in CONTROLS]:
        at = image.offset(va)
        if image.blob[at:at + len(raw) // 2].hex() != raw:
            raise X.EvidenceError("%#x (%s): %s" % (va, what, image.blob[at:at + len(raw) // 2].hex()))
    rows = cases(image)
    text = "".join("\t".join(map(str, row)) + "\n" for row in [("part", "input", "result"), *rows, *panics(image)])
    if "--write" in sys.argv:
        (HERE / "cases.tsv").write_text(text)
    elif (HERE / "cases.tsv").read_text() != text:
        raise SystemExit("drift in cases.tsv")
    for name, va, _, new in CONTROLS:
        changed = cases(image, {va + i: b for i, b in enumerate(bytes.fromhex(new))})
        count = sum(a != b for a, b in zip(rows, changed))
        if not count:
            raise X.EvidenceError("%s changed nothing" % name)
        print("control %s: %d of %d cases change" % (name, count, len(rows)))
    print(X.SHA256)
    print("cases=%d panics=2 carry_instructions=%d controls=%d" % (len(rows), len(CARRY), len(CONTROLS)))


if __name__ == "__main__":
    main()
