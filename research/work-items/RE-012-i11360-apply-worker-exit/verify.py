#!/usr/bin/env python3
"""RE-012 #11360: what ends the #115 thread that applies blocks.

    python3 -B verify.py               # rerun and compare with cases.tsv, then the byte patches
    python3 -B verify.py --write       # rewrite cases.tsv

The pinned ELF is read as data by tools/x86_115.py and never executed.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))

import x86_115 as X  # noqa: E402

HEAP = X.HEAP_BASE
FRAME = X.STACK_TOP - 0x4000  # rsp inside each function
FREEZE_AT, PAUSE = 0x4FCB86D, 0x70
SLEEP = 0x5A6E556
EQ_U64, EQ_TIME, EQ_COUNT, PANIC, PANIC_FMT = 0x64E80D8, 0x64E80E0, 0x64DFA18, 0x64DF730, 0x64DF6B8

# The receiver's way from the result of the join future to the thread, and its handler.
# Each row copies: address, bytes, from, to. A place is (frame or object, offset).
CARRY = [
    (0x2AF5C41, "f30f7f8588030000", None, ("result", 0x388)),
    (0x2AEC141, "488dbc24e0030000", ("result", 0x388), ("poller", 0x3E0 + 0x388)),
    (0x2AEC18C, "0f10842468070000", ("poller", 0x768), ("xmm0", 0)),
    (0x2AEC194, "0f29842430030000", ("xmm0", 0), ("poller", 0x330)),
    (0x2AEC218, "0f28842430030000", ("poller", 0x330), ("xmm0", 0)),
    (0x2AEC230, "0f29842450020000", ("xmm0", 0), ("poller", 0x250)),
    (0x2AEC866, "0f28842450020000", ("poller", 0x250), ("xmm0", 0)),
    (0x2AEC87E, "0f11842498190000", ("xmm0", 0), ("poller", 0x1998)),
    (0x2AEC9B6, "488dbc24c8380000", ("poller", 0x1998), ("poller", 0x38C8 + 0x118)),
    (0x2AEC9DE, "488dbc24501f0000", ("poller", 0x39E0), ("poller", 0x1F50 + 0x7D0)),
    (0x2AECA19, "488dbc2440270000", ("poller", 0x2720), ("poller", 0x2740 + 0x7D0)),
    (0x2AECAB4, "0f108424102f0000", ("poller", 0x2F10), ("xmm0", 0)),
    (0x2AECAC4, "0f1183b0090000", ("xmm0", 0), ("state", 0x9B0)),
    (0x2AEE2BF, "0f1083b0090000", ("state", 0x9B0), ("xmm0", 0)),
    (0x2AEE2D5, "0f118424a00a0000", ("xmm0", 0), ("poller", 0xAA0)),
    (0x2AEE334, "488db424e0030000", ("poller", 0x3E0 + 0x6C0), ("closure", 0x6C0)),
]
# The validator hands the same receiver to a task that it starts for the join only.
JOIN_ONLY = [
    (0x2B4247B, "0f108424b8070000"),  # result 0x388 at 0x430
    (0x2B425A8, "0f1183a8030000"),
    (0x2B425BD, "4c8d255a3aacfd"),  # lea r12, the task name
]
CALLS = [  # from the worker to the engine, and the calls of the twin startup
    (0x5A6EA10, None, 0x4F122C0),
    (0x4F1234C, None, 0x4FCB590),
    (0x4FCB795, None, 0x56186C0),
    (0x5618710, None, 0x5A06600),
    (0x2CBC4B4, None, 0x2CC1120),
    (0x2CBC06B, None, 0x2B41B70),
    (0x2CC281F, 0x64E74D8, 0x5A81ED0),
]
FUNCTIONS = (0x5A6E1E0, 0x4FCB590, 0x5A06600, 0x5A820D0, 0x15ECCB0, 0x15EC360, 0x2AEAEF0, 0x2AF45F0, 0x2B41B70, 0x2CBBBE0,
             0x2CC1120)
CONTROLS = [  # name, address, old, new
    ("round_check", 0x5A6E3EA, "0f85081d0000", "0f84081d0000"),
    ("closed_queue", 0x5A6E335, "0f854c1d0000", "0f844c1d0000"),
    ("pause_test", 0x5A6E4EE, "0f848c000000", "0f858c000000"),
    ("pause_time", 0x5A6E502, "48bb00e40b5402000000", "48bb00e40b5401000000"),
    ("freeze_reached", 0x4FCB899, "0f94c1", "0f95c1"),
    ("freeze_passed", 0x4FCB8DC, "0f82ef030000", "0f86ef030000"),
    ("frozen_state", 0x5A066AF, "0f84d5130000", "0f85d5130000"),
    ("round_order", 0x5A066B8, "0f86b4130000", "0f82b4130000"),
    ("twin_flag", 0x2CBBCAE, "b101eb6b", "b100eb6b"),
    ("twin_mode", 0x2CBBC5E, "80f902", "80f901"),
    ("state_round", 0x5A066CA, "0f85d2130000", "0f84d2130000"),
]


class Runs:
    def __init__(self, image, patches=None):
        self.image, self.patches = image, patches

    def go(self, start, ends, regs, words):
        """Interpret from `start` to one of `ends`. `words` maps (address, size) to a value."""
        m = X.Machine(self.image, self.patches)
        m.memory.reset()
        m.memory.statics = {0x64F01D8: 0}  # the start time cell is initialised
        m.memory.put_bytes(HEAP, bytes(0x4000))
        m.memory.put_bytes(FRAME, bytes(0x400))
        m.regs = [X.POISON] * 16
        m.regs[X.RSP] = FRAME
        for reg, value in regs.items():
            m.regs[reg] = value
        for (at, size), value in words.items():
            m.memory.write(at, size, value)
        pc = start
        for _ in range(200):
            if pc in ends:
                return m, pc
            pc = m.step(X.decode(m.read_code, pc))
        raise X.Halt("no end reached")

    def receive(self, tag):
        """What the worker does with a receive result."""
        _, end = self.go(0x5A6E32D, (0x5A6E33B, 0x5A70087), {}, {(FRAME + 0x468, 4): tag})
        return "input" if end == 0x5A6E33B else "return"

    def parent(self, observed, expected):
        words = {(FRAME + 0x168, 8): expected}
        _, end = self.go(0x5A6E3DA, (0x5A6E3F0, 0x5A700F8), {X.RAX: observed}, words)
        return "apply" if end == 0x5A6E3F0 else "panic"

    def pause(self, flag):
        """After a block: `next`, or the clock and seconds of the sleep."""
        m, end = self.go(0x5A6E4E4, (0x5A6E580, SLEEP), {}, {(FRAME + 0x5C, 1): flag})
        if end == 0x5A6E580:
            return "next"
        if m.regs[X.RDX] != m.regs[X.RCX] or m.regs[X.RSI]:
            raise X.EvidenceError("sleep arguments")
        at = m.regs[X.RDX]
        return "sleep %d s, clock %d" % (m.memory.read(at, 8), m.regs[X.RDI])

    def freeze(self, height, freeze):
        """The byte at +0x20 of the result, after a block that gave `height`."""
        state = HEAP + 0x1000
        words = {(HEAP + 0xB00, 8): state, (state + 0x28, 8): height}
        if freeze is not None:
            words.update({(state + 0x1C58, 8): 1, (state + 0x1C60, 8): freeze})
        m, end = self.go(FREEZE_AT, (0x4FCB96A, 0x4FCBCD1), {X.R14: HEAP}, words)
        if end == 0x4FCBCD1:
            return "panic"
        frame = {(FRAME + 0x50 + i, 8): m.memory.read(FRAME + 0x50 + i, 8) for i in range(0, 0x50, 8)}
        frame[FRAME + 0xA8, 8] = HEAP + 0x3000
        m, _ = self.go(0x4FCBB62, (0x4FCBBBA,), {}, frame)
        return "pause=%d" % m.memory.read(HEAP + 0x3020, 1)

    def before(self, **change):
        """The checks of the engine before a block: the cold block reached, or `run`."""
        block, call, state = HEAP + 0x100, HEAP + 0x200, HEAP + 0x1000
        v = dict(round=9, parent=8, state_round=8, time=5, state_time=5, header=1, payload=1,
                 height=7, freeze=None, chain=3)
        v.update(change)
        words = {
            (call + 0x18, 8): block, (call + 0x10, 8): v["payload"],
            (block + 0x10, 8): v["header"], (block + 0x18, 8): v["round"], (block + 0x20, 8): v["parent"],
            (block + 0x28, 8): v["time"], (HEAP + 0x450, 8): state,
            (state + 0x18, 8): v["state_time"], (state + 0x28, 8): v["height"],
            (state + 0x30, 8): v["state_round"], (state + 0x170A, 1): v["chain"],
        }
        if v["freeze"] is not None:
            words.update({(state + 0x1C58, 8): 1, (state + 0x1C60, 8): v["freeze"]})
        ends = (0x5A06727, *COLD)
        _, end = self.go(0x5A06638, ends, {X.RBX: call, X.R15: HEAP}, words)
        return "run" if end == 0x5A06727 else COLD[end]

    def twin(self, mode):
        """The second startup, `0x2cbbbe0`: does it name the tasks of the stream?"""
        state, join = HEAP + 0x1000, HEAP + 0x1068
        words = {(state, 1): mode, (state + 0x10, 8): HEAP + 0x100, (HEAP + 0x100, 8): HEAP + 0x200,
                 (HEAP + 0x200, 8): 1}
        m, end = self.go(0x2CBBC40, (0x2CBBD29, 0x2CBC06B, 0x2CBBE6D), {X.RBX: state}, words)
        if end != 0x2CBBD29:
            return "shared startup 0x2b41b70"
        flag = m.memory.read(state + 0x112B, 1)
        # Between the slices are a check of the configuration and the join itself.
        m, _ = self.go(0x2CBBDBC, (0x2CBC4A2,), {X.RBX: state, X.R15: 0, X.R12: 0},
                       {(state + 0x112B, 1): flag, (FRAME + 0x148, 8): 0})
        flag = m.memory.read(join + 0x4F, 1)
        m, _ = self.go(0x2CC1177, (0x2CC118D,), {X.R15: join}, {(join + 0x4F, 1): flag})
        flag = m.memory.read(join + 0x48, 1)
        words = {(join + 0x48, 1): flag, (join, 8): HEAP + 0x200, (HEAP + 0x200, 8): 1}
        m, _ = self.go(0x2CC27EE, (0x2CC281F,), {X.RBX: join}, words)
        return "0x5a81ed0 with %d" % m.regs[X.RSI]


COLD = {0x5A07B40: "freeze passed", 0x5A07A8A: "frozen", 0x5A07A72: "round order", 0x5A07AA2: "state round",
        0x5A07ACA: "state time", 0x5A07AF2: "action count", 0x5A07B1D: "features"}


def cold(image, start):
    """Text and place of a panic: the registers at its call."""
    m = X.Machine(image, {})
    m.memory.reset()
    m.regs = [X.POISON] * 16
    m.regs[X.RSP] = FRAME
    pc = start
    for _ in range(12):
        code = image.blob[image.offset(pc):][:6]
        if code[:2] == b"\xff\x15":
            slot = pc + 6 + int.from_bytes(code[2:], "little", signed=True)
            break
        pc = m.step(X.decode(m.read_code, pc))
    else:
        raise X.Halt("no call")
    text = "left == right"
    if slot == PANIC:
        text = m.memory.bytes_at(m.regs[X.RDI], m.regs[X.RSI]).decode()
        place = X.RDX
    elif slot in (EQ_U64, EQ_TIME, EQ_COUNT):
        if m.regs[X.RDI] or m.regs[X.RCX]:  # assert_eq! without a message
            raise X.EvidenceError("assertion arguments")
        place = X.R9
    else:
        raise X.EvidenceError("%#x: slot %#x" % (start, slot))
    return text, "%s:%d:%d" % image.location(m.regs[place], image.relative())


def pieces(image, at, size):
    return repr(bytes(image.blob[image.offset(at):][:size]))[2:-1]


def cases(image, patches=None):
    run = Runs(image, patches)
    top = (1 << 64) - 1
    rows = [("receive", str(tag), run.receive(tag)) for tag in (0, 1)]
    for observed, expected in ((8, 8), (7, 8), (9, 8), (0, 0), (top, 0), (0, top)):
        rows.append(("parent", "%d, expected %d" % (observed, expected), run.parent(observed, expected)))
    rows += [("pause", str(flag), run.pause(flag)) for flag in (0, 1)]
    for height, freeze in ((7, None), (7, 8), (7, 7), (7, 6), (0, 0), (top, top), (top, 0)):
        rows.append(("freeze", "height %d, freeze %s" % (height, freeze), run.freeze(height, freeze)))
    for change in ({}, {"freeze": 8}, {"freeze": 7}, {"freeze": 6}, {"round": 8}, {"round": 7},
                   {"round": 20}, {"state_round": 7}, {"state_time": 6}, {"header": 2}, {"chain": 2},
                   {"freeze": 7, "round": 8}, {"round": 8, "state_round": 7}, {"state_round": 7, "state_time": 6}):
        rows.append(("before", " ".join("%s=%d" % pair for pair in change.items()) or "-", run.before(**change)))
    rows += [("twin", "mode %d" % mode, run.twin(mode)) for mode in range(4)]
    return rows


def constants(image):
    yield ("panic", "parent", *cold(image, 0x5A700F8))
    yield ("panic", "freeze after a block", *cold(image, 0x4FCBCD1))
    for start, name in COLD.items():
        yield ("panic", name, *cold(image, start))
    yield "text", "task report", pieces(image, 0x43786D, 28)
    yield "text", "join error", pieces(image, 0x44CEAC, 32)
    yield "text", "task name for the join", pieces(image, 0x60601E, 0x1B)


def static(image):
    blob = image.blob
    place = None
    for row in CARRY:
        va, raw, source, target = row
        if blob[image.offset(va):][:len(raw) // 2].hex() != raw:
            raise X.EvidenceError("%#x: carry" % va)
        if source is not None and source != place:
            raise X.EvidenceError("%#x: carry from %s, not %s" % (va, source, place))
        place = target
    for va, raw in JOIN_ONLY + [(va, old) for _, va, old, _ in CONTROLS]:
        if blob[image.offset(va):][:len(raw) // 2].hex() != raw:
            raise X.EvidenceError("%#x" % va)
    for va, slot, target in CALLS:
        raw = blob[image.offset(va):][:6]
        size = 5 if slot is None else 6
        to = va + size + int.from_bytes(raw[size - 4:size], "little", signed=True)
        if to != (slot or target) or (slot and image.relative()[slot] != target):
            raise X.EvidenceError("%#x: call" % va)
    for start in FUNCTIONS:
        image.exact_fde(start)


def main():
    image = X.load_image()
    static(image)
    rows = cases(image)
    more = list(constants(image))
    text = "".join("\t".join(row) + "\n" for row in [("part", "input", "result"), *rows, *more])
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
    print("cases=%d constants=%d carry_instructions=%d calls=%d functions=%d controls=%d"
          % (len(rows), len(more), len(CARRY) + len(JOIN_ONLY), len(CALLS), len(FUNCTIONS), len(CONTROLS)))


if __name__ == "__main__":
    main()
