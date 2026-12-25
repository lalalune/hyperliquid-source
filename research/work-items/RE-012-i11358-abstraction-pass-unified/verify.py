#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11358: what #115's pass 0x2c37ee0 does when the account class setter calls it with mode 3 and 5.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The pinned ELF is read as data and never executed. tools/x86_115.py interprets 0x2c37ee0 from its own
bytes, from entry to return, together with the collector 0x23616f0, its iterator 0x22b4d20 and the
vector growth 0x231e050 with its finish 0x231dc90. Hooks, each checking its arguments: the allocator
slots 0x64df480/0x64df4a0/0x64df490/0x64df588, the unused error drop 0x44e0810, the move 0x2a83ef0,
its error drop 0x2aae850, the per-reserve step 0x2a88380 and the unwrap slot 0x64df6a0.

    python3 -B research/work-items/RE-012-i11358-abstraction-pass-unified/verify.py [--write]

Prints observations.txt. --write also writes vectors.tsv, which src/hl-node reads in its tests.
"""
import itertools
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, RSP  # noqa: E402

ENTRY, COLLECT, NEXT, GROW, FINISH = 0x2C37EE0, 0x23616F0, 0x22B4D20, 0x231E050, 0x231DC90
MOVE, MOVE_DROP, STEP, UNUSED_DROP = 0x2A83EF0, 0x2AAE850, 0x2A88380, 0x44E0810
ALLOC, DEALLOC, ALLOC_ERR, REALLOC, UNWRAP = 0x64DF480, 0x64DF4A0, 0x64DF490, 0x64DF588, 0x64DF6A0
LOCATION = 0x644D810  # impl_abstraction.rs:407:40, passed to 0x2a88380
OK, UNUSED_WORD = 0x1A2, 0x156
EX = HEAP_BASE + 0x10000
USER = HEAP_BASE + 0x100
DEXES = HEAP_BASE + 0x20000
ARENA = HEAP_BASE + 0x80000
USED = 0x100000
U = bytes(range(0x41, 0x55))
STRIDE = 0x510


def require(cond, message):
    if not cond:
        raise SystemExit("FAIL: " + message)


class Run:
    def __init__(self, image, patches=None):
        m = self.m = X.Machine(image, patches)
        m.real = frozenset({COLLECT, NEXT, GROW, FINISH})
        for slot, hook in ((ALLOC, self.alloc), (DEALLOC, self.dealloc), (ALLOC_ERR, self.alloc_err),
                           (REALLOC, self.realloc), (UNWRAP, self.unwrap)):
            fake = 0xC0DE1000 + slot - 0x64DF000
            m.memory.statics[slot] = fake
            m.slots[fake] = hook
        m.calls.update({MOVE: self.move, MOVE_DROP: self.move_drop, STEP: self.step,
                        UNUSED_DROP: self.unused_drop})

    # allocator -------------------------------------------------------
    def alloc(self, m):
        size = m.regs[RDI]
        require(0 < size < 0x10000, "allocation size")
        ptr = self.next_free
        self.next_free += (size + 15) & ~15
        self.live[ptr] = size
        m.regs[RAX] = ptr

    def dealloc(self, m):
        ptr, size = m.regs[RDI], m.regs[RSI]
        require(self.live.pop(ptr, None) == size, "deallocation matches an allocation")
        require(m.regs[RDX] & 0xFFFFFFFF == 0, "deallocation flags")

    def realloc(self, m):
        ptr, new = m.regs[RDI], m.regs[RSI]
        old = self.live.pop(ptr, None)
        require(old is not None and new > old, "reallocation grows an allocation")
        out = self.next_free
        self.next_free += (new + 15) & ~15
        self.m.memory.put_bytes(out, self.m.memory.bytes_at(ptr, old))
        self.live[out] = new
        m.regs[RAX] = out

    def alloc_err(self, m):
        raise SystemExit("FAIL: allocation failure path")

    def unwrap(self, m):
        require(m.regs[RSI] == 0x2B, "unwrap message length")
        require(m.memory.read(m.regs[RDX], 2) == UNUSED_WORD, "unwrap error word")
        raise X.Panicked("unwrap")

    # hooks -----------------------------------------------------------
    def unused_drop(self, m):
        require(m.memory.read(m.regs[RDI], 2) == UNUSED_WORD, "unused error word")
        self.unused += 1

    def move(self, m):
        mem = m.memory
        out = m.regs[RDI]
        require(m.regs[RSI] == EX and m.regs[RDX] == USER, "move state and user")
        sp = m.regs[RSP]  # return address at [RSP]
        a7_tag, a8 = mem.read(sp + 8, 8), mem.read(sp + 0x18, 8)
        self.trace.append(("move", m.regs[RCX], m.regs[R8], m.regs[R9], a7_tag, a8))
        outcome = self.case["outcomes"][len([t for t in self.trace if t[0] == "move"]) - 1]
        mem.write(out, 2, OK if outcome else 0xF1)
        m.regs[RAX] = out

    def move_drop(self, m):
        require(m.memory.read(m.regs[RDI], 2) == 0xF1, "dropped move error")
        self.trace.append(("drop",))

    def step(self, m):
        mem = m.memory
        require(m.regs[RDI] == EX and m.regs[R9] == LOCATION, "step state and location")
        require(mem.bytes_at(m.regs[RSI], 20) == U, "step user copy")
        self.trace.append(("step", m.regs[RDX], m.regs[RCX], m.regs[R8]))

    # state -----------------------------------------------------------
    def run(self, case):
        self.case, self.trace, self.unused, self.live = case, [], 0, {}
        self.next_free = ARENA
        m = self.m
        m.memory.reset(USED)
        m.memory.put_bytes(EX, bytes(0x8000))
        m.memory.put_bytes(USER, U)
        dexes = case["dexes"]
        m.memory.write(EX + 0x7C8, 8, DEXES)
        m.memory.write(EX + 0x7D0, 8, len(dexes))
        for i, (index, token) in enumerate(dexes):
            rec = DEXES + STRIDE * i
            m.memory.put_bytes(rec, bytes(STRIDE))
            m.memory.write(rec + 0x50, 8, index)
            m.memory.write(rec + 0x58, 8, token)
        args = {RDI: EX, RSI: USER, RDX: case["mode"], RCX: case["op"], R8: 0xBADBAD}
        try:
            m.run(ENTRY, args)
        except X.Panicked:
            return "panic", tuple(self.trace)
        require(not self.live, "every allocation is released")
        return "ok", tuple(self.trace)


def model(case):
    """The reconstruction: (result, calls)."""
    mode, dexes = case["mode"], case["dexes"]
    if mode < 2:
        return "ok", ()
    calls = []
    moves = 0
    for index, _token in dexes:
        if index >= len(dexes):
            return "panic", tuple(calls)
        token = dexes[index][1]
        if mode == 4:
            calls.append(("step", token, 1, index))
            continue
        ok = case["outcomes"][moves]
        moves += 1
        calls.append(("move", token, 1, index, 0, 0))
        if not ok:
            calls.append(("drop",))
    return "ok", tuple(calls)


def cases():
    tokens = (0, 150, 0xFFFF_FFFF, 7)
    for n in range(0, 6):
        for mode in (0, 1, 3, 4):
            dexes = [(i, tokens[i % 4] + i) for i in range(n)]
            for pattern in sorted({tuple((j >> k) & 1 for k in range(n)) for j in (0, 1, 2, 5, (1 << n) - 1)}):
                yield {"mode": mode, "op": 5, "dexes": dexes, "outcomes": [b == 0 for b in pattern]}
    # the index field, not the position, selects the record
    for perm in itertools.permutations(range(3)):
        dexes = [(p, 100 + i) for i, p in enumerate(perm)]
        yield {"mode": 3, "op": 5, "dexes": dexes, "outcomes": [True] * 3}
    yield {"mode": 3, "op": 5, "dexes": [(0, 9), (0, 8)], "outcomes": [True, False]}
    for bad in (2, 3, 1 << 63):
        yield {"mode": 3, "op": 5, "dexes": [(0, 9), (bad, 8)], "outcomes": [True, True]}
        yield {"mode": 4, "op": 5, "dexes": [(bad, 9)], "outcomes": [True]}


# One-byte changes to the target; each must change an interpreted result or stop the run.
MUTANTS = (
    ("mode 3/4 test of the pass", 0x2C381D5, 0x01),
    ("mode 4 selects the reserve step", 0x2C3820D, 0x03),
    ("perpetual flag of the move", 0x2C38704, 0x00),
    ("token offset in the move loop", 0x2C38700, 0x50),
    ("token offset in the step loop", 0x2C38262, 0x50),
    ("move success test", 0x2C3873E, 0x85),
    ("iterator mode 3/4 test", 0x22B4D93, 0x01),
    ("iterator lower mode bound", 0x22B4D87, 0x04),
    ("record stride of the selection", 0x2C380C4, 0x00),
)


def mutants(image, base_rows):
    lines = []
    for name, va, byte in MUTANTS:
        require(image.blob[image.offset(va)] != byte, f"mutant {name} changes a byte")
        run = Run(image, {va: byte})
        run.m.step_limit = X.MUTANT_STEP_LIMIT
        caught = 0
        for case, want in base_rows:
            try:
                got = run.run(case)
            except (X.Halt, SystemExit, X.EvidenceError):
                caught += 1
                continue
            caught += got != want
        require(caught > 0, f"mutant {name} at {va:#x} was not detected")
        lines.append(f"mutant {va:#x}={byte:#04x} {name}: detected in {caught} cases")
    return lines


def main():
    image = X.load_image()
    for va in (ENTRY, COLLECT, NEXT, GROW, FINISH):
        image.exact_fde(va)
    run = Run(image)
    rows, out = [], []
    for case in cases():
        got = run.run(case)
        want = model(case)
        require(got == want, f"case {case}: interpreted {got} != model {want}")
        rows.append((case, got))
    seen = run.m.seen
    lines = [
        "target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        f"cases {len(rows)} all equal model()",
        f"panics {sum(1 for _, g in rows if g[0] == 'panic')}",
        f"moves {sum(1 for _, g in rows for c in g[1] if c[0] == 'move')}",
        f"steps {sum(1 for _, g in rows for c in g[1] if c[0] == 'step')}",
        f"distinct instructions reached {len(seen)}",
    ]
    for va in (0x2C380BD, 0x2C386BD, 0x2C3872E, 0x2C387B2, 0x2C38220, 0x2C38290, 0x2C38A0C, 0x22B4E56):
        lines.append(f"reached {va:#x} {va in seen}")
    lines += mutants(image, rows)
    print("\n".join(lines))
    if "--write" in sys.argv:
        with open(HERE / "vectors.tsv", "w") as f:
            f.write("mode\tdexes\toutcomes\tresult\tcalls\n")
            for case, (result, calls) in rows:
                f.write("\t".join([
                    str(case["mode"]),
                    ",".join(f"{i}:{t}" for i, t in case["dexes"]) or "-",
                    "".join("1" if o else "0" for o in case["outcomes"]) or "-",
                    result,
                    ";".join(":".join(str(v) for v in c) for c in calls) or "-",
                ]) + "\n")


if __name__ == "__main__":
    main()
