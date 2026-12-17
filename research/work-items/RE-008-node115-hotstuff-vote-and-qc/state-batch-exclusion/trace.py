"""Replay the two state lookups against node #115, using the sibling FDE reader."""
from pathlib import Path
import runpy

reader = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
reader["record"](
    [(0x2e07a00, 0x2e08745), (0x243c7c0, 0x243c88f), (0x24c58a0, 0x24c5a6b)],
    [(0x2e07a88, 0x2e07aa3), (0x2e08058, 0x2e0806a), (0x2e080db, 0x2e080ff),
     (0x2e0820d, 0x2e08282), (0x2e08617, 0x2e08626),
     (0x243c7c0, 0x243c88f), (0x24c58a0, 0x24c5a6b)],
    {0x2e07a88: ("movabs", "r12, 0x8000000000000001"),
     0x2e07a99: ("lea", "rcx, [r12 - 1]"),
     0x2e0822d: ("lea", "rdi, [rbx + 0xd8]"),
     0x2e08237: ("jne", "0x2e0825b"),
     0x2e08248: ("call", "0x243c7c0"), 0x2e08250: ("je", "0x2e080db"),
     0x2e08256: ("jmp", "0x2e08617"), 0x2e08263: ("call", "0x24c58a0"),
     0x2e0826a: ("jne", "0x2e080db"), 0x2e08270: ("cmp", "rdx, qword ptr [rbx + 0xf0]"),
     0x2e08277: ("jae", "0x2e080db"), 0x2e0827d: ("jmp", "0x2e08617"),
     0x24c5a32: ("mov", "edx, 0x20"), 0x24c5a59: ("mov", "rdx, r14")},
    [(0x2e08237, 0), (0x2e08248, 1), (0x2e08250, 1), (0x2e08263, 1),
     (0x2e0826a, 1), (0x2e08277, 1), (0x24c5a32, 1)])
