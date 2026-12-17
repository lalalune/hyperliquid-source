"""Decode the vote timestamp loop without running the node."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
r["record"](
    [(0x2e07a00, 0x2e08745)],
    [(0x2e07d19, 0x2e07d46), (0x2e07dc6, 0x2e07f73), (0x2e08058, 0x2e0806a)],
    {0x2e07d39: ("cmp", "rax, qword ptr [rbx + 0x380]"),
     0x2e07d40: ("jbe", "0x2e07f5d"),
     0x2e07e44: ("setne", "r8b"),
     0x2e07e86: ("mov", "esi, 0xf6401a"),
     0x2e07f08: ("setle", "sil"),
     0x2e07f14: ("setbe", "sil"),
     0x2e07f2f: ("ja", "0x2e07f4e"),
     0x2e07f48: ("jne", "0x2e08058"),
     0x2e07f51: ("mov", "rbp, rax"),
     0x2e07f57: ("jne", "0x2e07d1c")},
    [(0x2e07d39, 3), (0x2e07d40, 1), (0x2e07e44, 2), (0x2e07e86, 1),
     (0x2e07f08, 2), (0x2e07f14, 2), (0x2e07f2f, 0), (0x2e07f48, 1),
     (0x2e07f51, 2), (0x2e07f57, 1)])
