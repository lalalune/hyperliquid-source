"""Static node #115 pending block traversal and lookup."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
helpers = [(0x238f9a0, 0x238fbcb), (0x243cbb0, 0x243cc7a), (0x24c5ba0, 0x24c5d7d)]
edges = {
    0x2e07aa6: ("jne", "0x2e07ad3"),
    0x2e07aeb: ("cmovae", "rdx, rax"),
    0x2e07afe: ("ja", "0x2e07b10"),
    0x2e07b17: ("imul", "rcx, rcx, 0x198"),
    0x2e07bb3: ("cmp", "rsi, r13"),
    0x2e07bb6: ("je", "0x2e07d06"),
    0x2e07bc1: ("lea", "rdx, [rcx + 0x198]"),
    0x2e07c0d: ("je", "0x2e08058"),
    0x2e07c31: ("cmove", "rcx, rsi"),
    0x2e07c42: ("je", "0x2e07bb0"),
    0x2e07c53: ("je", "0x2e07d0a"),
    0x2e07cc3: ("call", "0x238f9a0"),
    0x2e07d06: ("add", "r14, 0x20"),
    0x2e07e6e: ("call", "0x243cbb0"),
    0x2e07ea6: ("call", "0x24c5ba0"),
    0x238fa10: ("mov", "rdx, qword ptr [rdx + 0x1198]"),
    0x238fb71: ("imul", "rdx, rax, 0x178"),
    0x243cc09: ("mov", "edx, 0x20"),
    0x243cc34: ("je", "0x243cc00"),
    0x24c5bd9: ("mov", "edx, 0x20"),
    0x24c5c8f: ("cmovg", "r13, r12"),
}
r["record"]([(0x2e07a00, 0x2e08745)] + helpers,
            [(0x2e07a67, 0x2e07d46), (0x2e07e4e, 0x2e07eeb)] + helpers,
            edges, [(a, -1) for a in edges])
