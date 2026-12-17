"""Check selected #115 proposal instructions statically. Run from repository root."""
from pathlib import Path
import runpy

packet = Path(__file__).resolve().parents[1]
elf = runpy.run_path(str(packet / "ancestor-batch-exclusion/trace.py"))
edges = {
    0x2e11a27: ("call", "0x2e13ea0"),
    0x2e14132: ("mov", "qword ptr [rsp + 0x48], rbp"),
    0x2e14355: ("lea", "rdx, [r13 + 0x720]"),
    0x2e14c28: ("mov", "qword ptr [r12 + 0xaf0], rax"),
    0x2e14c78: ("je", "0x2e14cec"),
    0x2e14ca5: ("jmp", "0x2e15240"),
    0x2e14d0c: ("jne", "0x2e15240"),
    0x2e14d54: ("je", "0x2e15240"),
    0x2e14dda: ("mov", "rax, qword ptr [r12 + 0x750]"),
    0x2e14dec: ("cmovne", "rcx, rax"),
    0x2e14dfb: ("jne", "0x2e14f5d"),
    0x2e14e11: ("call", "0x2e30040"),
    0x2e14eae: ("mov", "qword ptr [r12 + 0x838], r14"),
    0x2e14f6a: ("je", "0x2e15240"),
    0x2e14f70: ("mov", "rcx, qword ptr [r12 + 0x8c0]"),
    0x2e14f82: ("cmovne", "rdx, rcx"),
    0x2e14f89: ("jne", "0x2e15240"),
    0x2e14f9c: ("call", "0x2e30150"),
    0x2e14fa9: ("cmp", "rax, qword ptr [r12 + 0x868]"),
    0x2e14fb1: ("jbe", "0x2e15039"),
    0x2e14fc7: ("call", "0x2e153d0"),
    0x2e150d3: ("jne", "0x2e14ea6"),
    0x2e150d9: ("jmp", "0x2e14eae"),
}
# Flip condition bits on the successor and recovery branches.
condition = {0x2e14dec: 2, 0x2e14f82: 2, 0x2e14dfb: 1, 0x2e14f6a: 1,
             0x2e14f89: 1, 0x2e14fb1: 1, 0x2e150d3: 1}
elf["record"](
    [(0x2e112f0, 0x2e11afb), (0x2e13ea0, 0x2e153c9), (0x2e153d0, 0x2e154d4),
     (0x2e30040, 0x2e30144), (0x2e30150, 0x2e303a0)],
    [(0x2e11a27, 0x2e11a2c), (0x2e13eb1, 0x2e13ee7), (0x2e140f9, 0x2e14137),
     (0x2e14355, 0x2e143a3), (0x2e14c03, 0x2e14caa), (0x2e14cec, 0x2e14e16),
     (0x2e14e8c, 0x2e14fcc), (0x2e15039, 0x2e15061), (0x2e150c7, 0x2e150de),
     (0x2e15240, 0x2e1525a), (0x2e15480, 0x2e154a1), (0x2e300f4, 0x2e3010e),
     (0x2e30170, 0x2e30183), (0x2e302eb, 0x2e302f2)],
    edges, [(a, condition.get(a, -1)) for a in edges],
)
