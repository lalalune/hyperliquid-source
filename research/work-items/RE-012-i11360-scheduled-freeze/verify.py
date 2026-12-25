#!/usr/bin/env python3
"""RE-012 #11360: the scheduled freeze height of #115, and errors when storing.

    python3 -B verify.py               # rerun, compare with votes.tsv and files.tsv, then the byte patches
    python3 -B verify.py --write       # rewrite both tables

The pinned ELF is read as data by tools/x86_115.py and never executed.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))

import x86_115 as X  # noqa: E402

HEAP = X.HEAP_BASE
STATE, OUT, PATH = HEAP + 0x1000, HEAP + 0x100, HEAP + 0x3000
FRAME = X.STACK_TOP - 0x4000  # rsp inside each function
TOP = (1 << 64) - 1
LIMIT = 0x0CCCCCCCCCCCCCCC

# Dispatcher, its relative jump table, the arm for index 31, the register
# with the state, the setter, the offset of the scheduled height, the common exits.
ARMS = [
    (0x28CD7A0, 0x5FC024, 0x28CF27A, X.R12, 0x2BEE670, 0x10E8, (0x28D5E0C, 0x28D28EC)),
    (0x538CD30, 0x92246C, 0x538E811, X.R13, 0x54C9A90, 0x10E8, (0x5394EA0, 0x5391C2E)),
    (0x5397B50, 0x9226B4, 0x5399631, X.R13, 0x54C9B80, 0x1C58, (0x539FCC0, 0x539CA4E)),
]
FUNCTIONS = (0x59EC200, 0x5443930, 0x5485F80, 0x5485A60, *(row[4] for row in ARMS))
WRITE, ALLOC, FREE, COPY, PANIC, UNWRAP = 0x64E09E8, 0x64DF480, 0x64DF4A0, 0x64DF508, 0x64DF730, 0x64DF6A0
TOUCH, LINK = 0x64E09E0, 0x64E4F38
PATH_SLOT = 0x64EBC88
ENTRY, DONE, FAILED = 0x59EC385, 0x59EC53C, 0x59ED529
CONTROLS = [  # name, address, old, new
    ("too_large", 0x28CF28B, "0f83e46e0000", "0f86e46e0000"),
    ("already_set", 0x2BEE690, "7336", "7736"),
    ("below_height", 0x2BEE699, "7223", "7623"),
    ("window", 0x2BEE69E, "4881efb03cffff", "4881efaf3cffff"),
    ("window_end", 0x2BEE6BC, "7614", "7214"),
    ("is_scheduled", 0x59EC389, "83b8e810000001", "83b8e810000000"),
    ("freeze_passed", 0x59EC3A9, "0f822c100000", "0f862c100000"),
    ("freeze_reached", 0x59EC3AF, "0f8587010000", "0f8487010000"),
    ("write_error", 0x59EC528, "0f85fb0f0000", "0f84fb0f0000"),
    ("touch_error", 0x54860A9, "0f857f020000", "0f847f020000"),
]


class Runs:
    def __init__(self, image, patches=None):
        self.image, self.patches = image, patches
        self.path_cell = image.relative()[PATH_SLOT]

    def go(self, start, ends, regs, words, slots=None, real=()):
        m = X.Machine(self.image, self.patches)
        m.memory.reset()
        # The start time cell and the cell of the path are initialised.
        m.memory.statics = {0x64F01D8: 0, PATH_SLOT: self.path_cell, 0x64FDD18: 0, 0x64FDD08: PATH, 0x64FDD10: 7}
        m.memory.put_bytes(HEAP, bytes(0x4000))
        m.memory.put_bytes(FRAME, bytes(0x400))
        # Each modelled slot holds its own address.
        m.slots, m.real = slots or {}, frozenset(real)
        m.memory.statics.update({slot: slot for slot in m.slots})
        m.regs = [X.POISON] * 16
        m.regs[X.RSP] = FRAME
        for reg, value in regs.items():
            m.regs[reg] = value
        for (at, size), value in words.items():
            m.memory.write(at, size, value)
        pc = start
        for _ in range(600):
            if pc in ends:
                return m, pc
            pc = m.step(X.decode(m.read_code, pc))
        raise X.Halt("no end reached")

    def vote(self, arm, scheduled, height, new):
        """Arm 31 of one dispatcher: (tag, detail, scheduled height after it)."""
        _, _, entry, state, setter, at, ends = arm
        words = {(HEAP + 8, 8): new, (STATE + 0x28, 8): height, (FRAME + 8, 8): OUT}
        if scheduled is not None:
            words.update({(STATE + at, 8): 1, (STATE + at + 8, 8): scheduled})
        m, _ = self.go(entry, ends, {X.R15: HEAP, state: STATE}, words, real=(setter,))
        tag = m.memory.read(OUT, 2)
        detail = None if tag == 0x1A2 else m.memory.read(OUT + 8, 8)
        after = m.memory.read(STATE + at + 8, 8) if m.memory.read(STATE + at, 8) else None
        return "%#x" % tag, detail, after

    def freeze_file(self, height, freeze, error=0):
        """After a block: the text that is written, and where the driver goes on."""
        seen = []

        def write(m):
            text = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RSI]).decode()
            if (m.regs[X.RDX], m.regs[X.RCX]) != (PATH, 7):
                raise X.EvidenceError("path")
            seen.append("write %s" % text)
            m.regs[X.RAX] = error

        def alloc(m):
            m.regs[X.RAX] = HEAP + 0x3800

        def copy(m):
            m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
            m.regs[X.RAX] = m.regs[X.RDI]

        words = {(HEAP, 8): STATE, (STATE + 0x28, 8): height, (FRAME + 0xC8, 8): height}
        if freeze is not None:
            words.update({(STATE + 0x10E8, 8): 1, (STATE + 0x10F0, 8): freeze})
        slots = {WRITE: write, ALLOC: alloc, COPY: copy, FREE: lambda m: None}
        ends = (DONE, FAILED, 0x59ED3DB)
        _, end = self.go(ENTRY, ends, {X.RBP: HEAP, X.R13: HEAP}, words, slots)
        return ", ".join([*seen, {DONE: "go on", FAILED: "unwrap", 0x59ED3DB: "assertion"}[end]])

    def store(self, touch, link):
        """The end of the function that stores a checkpoint."""
        seen = []

        def call(name, result):
            def hook(m):
                seen.append(name)
                m.regs[X.RAX] = result
            return hook

        # An error is an object whose first word is its table; `drop` is freed by #115.
        table = HEAP + 0x200
        words = {(HEAP + 0x300, 8): table, (table, 8): 0x1000}
        slots = {TOUCH: call("touch", touch and 1), LINK: call("link", link and HEAP + 0x300)}
        _, end = self.go(0x54860A0, (0x54860DC, 0x548632E, 0x54860DA), {}, words, slots)
        if end == 0x54860DA:
            seen.append("drop the error")
        return ", ".join([*seen, "unwrap" if end == 0x548632E else "go on"])


def votes(run):
    values = [(s, h, n) for h in (0, 1, 7, 90_000) for s in (None, h, h + 1, h + 50_000)
              for n in (0, 1, h - 1, h, h + 1, h + 2, h + 49_999, h + 50_000, h + 50_001) if n >= 0]
    values += [(None, 7, LIMIT - 1), (None, 7, LIMIT), (None, 7, TOP), (3, 7, LIMIT), (3, 7, 2), (3, 7, 3),
               (None, TOP - 1, LIMIT - 1), (None, LIMIT - 50_001, LIMIT - 1), (None, LIMIT - 50_000, LIMIT - 1)]
    text = lambda value: "-" if value is None else str(value)
    rows = [("scheduled", "height", "new", "tag", "detail", "after")]
    for case in dict.fromkeys(values):
        results = {run.vote(arm, *case) for arm in ARMS}
        rows.append((*map(text, case), "|".join(sorted(r[0] for r in results)),
                     "|".join(sorted(text(r[1]) for r in results)), "|".join(sorted(text(r[2]) for r in results))))
    return rows


def files(run):
    rows = [("part", "input", "result")]
    for height, freeze in ((7, None), (7, 8), (7, 7), (7, 6), (0, 0), (10, 10), (100, 100), (999, 999), (1000, 1000),
                           (99_999, 99_999), (123_456_789, 123_456_789), (TOP, TOP), (TOP, 0)):
        rows.append(("freeze file", "height %d, freeze %s" % (height, freeze), run.freeze_file(height, freeze)))
    rows.append(("freeze file", "height 7, freeze 7, write fails", run.freeze_file(7, 7, 1)))
    for touch in (0, 1):
        for link in (0, 1):
            rows.append(("checkpoint", "touch fails %d, link fails %d" % (touch, link), run.store(touch, link)))
    return rows


def places(image):
    """The unwraps, with their source positions."""
    relative = image.relative()
    for name, start in (("freeze file", FAILED), ("checkpoint", 0x548632E)):
        m = X.Machine(image, {})
        m.memory.reset()
        m.regs = [X.POISON] * 16
        m.regs[X.RSP] = FRAME
        pc = start
        while image.blob[image.offset(pc):][:2] != b"\xff\x15":
            pc = m.step(X.decode(m.read_code, pc))
        if pc + 6 + int.from_bytes(image.blob[image.offset(pc) + 2:][:4], "little", signed=True) != UNWRAP:
            raise X.EvidenceError("%#x: not an unwrap" % pc)
        text = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RSI]).decode()
        yield "panic", name, "%s, %s:%d:%d" % (text, *image.location(m.regs[X.R8], relative))


def static(image):
    for start, table, arm, *_ in ARMS:
        image.exact_fde(start)
        at = image.offset(table) + 31 * 4
        target = table + int.from_bytes(image.blob[at:at + 4], "little", signed=True)
        if target != arm:
            raise X.EvidenceError("%#x: entry 31 is %#x" % (table, target))
    for start in FUNCTIONS:
        image.exact_fde(start)
    for _, va, old, _ in CONTROLS:
        if image.blob[image.offset(va):][:len(old) // 2].hex() != old:
            raise X.EvidenceError("%#x" % va)


def main():
    image = X.load_image()
    static(image)
    tables = {"votes.tsv": votes(Runs(image)), "files.tsv": files(Runs(image)) + list(places(image))}
    for name, rows in tables.items():
        if name == "votes.tsv" and any("|" in cell for row in rows for cell in row):
            raise X.EvidenceError("the dispatchers differ")
        text = "".join("\t".join(row) + "\n" for row in rows)
        if "--write" in sys.argv:
            (HERE / name).write_text(text)
        elif (HERE / name).read_text() != text:
            raise SystemExit("drift in " + name)
    before = votes(Runs(image)) + files(Runs(image))
    for name, va, _, new in CONTROLS:
        run = Runs(image, {va + i: b for i, b in enumerate(bytes.fromhex(new))})
        count = sum(a != b for a, b in zip(before, votes(run) + files(run)))
        if not count:
            raise X.EvidenceError("%s changed nothing" % name)
        print("control %s: %d of %d rows change" % (name, count, len(before) - 2))
    print(X.SHA256)
    print("votes=%d dispatchers=%d files=%d panics=2 functions=%d controls=%d"
          % (len(tables["votes.tsv"]) - 1, len(ARMS), len(tables["files.tsv"]) - 3, len(FUNCTIONS) + len(ARMS), len(CONTROLS)))


if __name__ == "__main__":
    main()
