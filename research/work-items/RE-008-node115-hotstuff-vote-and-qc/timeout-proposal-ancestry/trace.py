"""RE-008 proposal ancestor flow and zero-hash round comparison."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
edges = {
    0x2e14355: ("lea", "rdx, [r13 + 0x720]"),
    0x2e1435c: ("lea", "r15, [r13 + 0xb8]"),
    0x2e1439e: ("call", "0x2e20b00"),
    0x2e143ab: ("je", "0x2e14513"),
    0x2e143dd: ("movzx", "ecx, byte ptr [rsp + 0xb0]"),
    0x2e14422: ("lea", "rcx, [rsp + 0x438]"),
    0x2e1442d: ("mov", "r8d, 5"),
    0x2e14433: ("call", "0x2e20050"),
    0x2e14440: ("je", "0x2e145a7"),
    0x2e20061: ("mov", "dword ptr [rsp + 0x74], r8d"),
    0x2e20093: ("movups", "xmm1, xmmword ptr [rcx + 0x10]"),
    0x2e20b28: ("movups", "xmm0, xmmword ptr [rdx + 0x48]"),
    0x2e20b73: ("mov", "rax, qword ptr [rsi + 0x2d0]"),
    0x2e20b7a: ("mov", "qword ptr [rsp + 0x90], rax"),
    0x2e20b87: ("mov", "rax, qword ptr [rsi + 0x2c8]"),
    0x2e20bc0: ("je", "0x2e20ffd"),
    0x2e20c3d: ("je", "0x2e20ffd"),
    0x2e20d97: ("jbe", "0x2e2100e"),
    0x2e20ffd: ("mov", "rax, qword ptr [rsp + 0x90]"),
    0x2e2100c: ("ja", "0x2e2103a"),
    0x2e21012: ("jne", "0x2e2103a"),
    0x2e2102b: ("mov", "byte ptr [rcx], 0"),
    0x2e21057: ("mov", "byte ptr [rax], 1"),
    0x2e14528: ("movups", "xmmword ptr [rsp + 0x3d0], xmm0"),
    0x2e14783: ("mov", "r14, qword ptr [rsp + 0x3d0]"),
    0x2e147c9: ("mov", "edx, 0x20"),
    0x2e147fc: ("je", "0x2e146d0"),
}
r["record"]([(0x2e13ea0,0x2e153c9),(0x2e20b00,0x2e210ef),(0x2e20050,0x2e20afe)],
            [(0x2e14355,0x2e14446),(0x2e14513,0x2e14538),(0x2e14783,0x2e14826),
             (0x2e20b00,0x2e20bc6),(0x2e20bf0,0x2e20c43),(0x2e20d62,0x2e20d9d),
             (0x2e20ffd,0x2e21076),(0x2e20050,0x2e200a7)],
            edges, [(a,-1) for a in edges])

# Interpret only the two unsigned branches on the zero-hash path.
# A maximal first header meets the committed boundary at MAX itself.
rows = Path(__file__).with_name("compare.log").read_text().splitlines()
cases = set()
changed = 0
for row in rows:
    committed, anchor, depth, tag = map(int, row.split())
    assert depth in (0, 1) and 0 <= min(committed, anchor) <= max(committed, anchor) < 2**64
    cases.add((committed, anchor, depth))
    at_boundary = depth and committed == 2**64 - 1
    if at_boundary:
        expected = 0
    elif anchor > committed:  # ja
        expected = 1
    elif anchor != committed:  # jne
        expected = 1
    else:
        expected = 0
    assert tag == expected, row
    changed += int(expected != int(not at_boundary and committed != 0))
assert len(rows) == len(cases) == 98
print("Rust result tags matched", len(cases), "old zero-only predicate mismatches", changed)
