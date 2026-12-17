"""Static proposal branches vs the compiled Rust continuation, from repository root."""
from pathlib import Path
import json
import runpy
import sys

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
edges = {
    0x2e11a27: ("call", "0x2e13ea0"),
    0x2e140bc: ("mov", "rax, qword ptr [r13 + 0xaf0]"),
    0x2e147fc: ("je", "0x2e146d0"),
    0x2e14a2c: ("je", "0x2e146d0"),
    0x2e14a57: ("call", "0x24c58a0"),
    0x2e14a68: ("jb", "0x2e146d0"),
    0x2e14b4a: ("cmp", "r13, 0x63"),
    0x2e14b51: ("jae", "0x2e14bc5"),
    0x2e14b80: ("cmovb", "rbp, rax"),
    0x2e14b90: ("cmp", "rbp, 0x4c4b40"),
    0x2e14b97: ("ja", "0x2e14bc2"),
    0x2e14c1a: ("je", "0x2e14caa"),
    0x2e14c20: ("mov", "rax, qword ptr [r12 + 0xae0]"),
    0x2e14c28: ("mov", "qword ptr [r12 + 0xaf0], rax"),
    0x2e15164: ("mov", "r15, qword ptr [r12 + 0x380]"),
    0x2e151fc: ("cmove", "rax, rcx"),
    0x2e1520d: ("je", "0x2e15212"),
    0x2e15215: ("jbe", "0x2e15172"),
    0x2e1521b: ("cmp", "qword ptr [rdx + 0x10], 0"),
    0x2e1522c: ("cmp", "byte ptr [r12 + 0x8d1], 1"),
    0x2e1523a: ("je", "0x2e14c20"),
    0x2e1525f: ("jmp", "0x2e14c20"),
}
r["record"]([(0x2e112f0,0x2e11afb),(0x2e13ea0,0x2e153c9)],
            [(0x2e11a27,0x2e11a2c),(0x2e140bc,0x2e140ca),(0x2e1466d,0x2e146d8),
             (0x2e14747,0x2e14826),(0x2e1499b,0x2e14c30),(0x2e14caa,0x2e14cec),
             (0x2e150de,0x2e15264)],edges,[(a,-1) for a in edges])
seen = set()
writes = empty = 0
for line in sys.stdin:
    sizes, committed, parent, count, flag, mark, ids = map(json.loads,line.split("|"))
    seen.add((tuple(sizes),committed,parent,count,flag))
    rbp = 0
    expected = []
    for i, size in enumerate(sizes):
        rcx = (rbp + size) % 2**64
        rbp = 2**64-1 if rcx < rbp else rcx
        if rbp > 0x4c4b40:
            break
        expected.append(i)
        if i >= 0x63:
            break
    inc = (parent + 1) % 2**64
    scan = (inc or 2**64-1) > committed and count != 0
    store = bool(expected or scan or flag == 1)
    assert ids == expected and mark == (9 if store else 8), line
    writes += store
    empty += store and not ids
assert len(seen) == 768
print(json.dumps(dict(matches=len(seen),stores=writes,empty_stores=empty,corruptions=len(edges))))
