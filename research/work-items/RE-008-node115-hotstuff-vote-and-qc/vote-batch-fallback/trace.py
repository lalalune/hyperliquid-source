"""Verify both calls, both representations, and the payload limit offline."""
from pathlib import Path
import runpy
import subprocess

reader = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
print(subprocess.check_output(["rustc", "-V"], text=True).strip())
edges = {
    0x2e07da4: ("lea", "rdi, [rbx + 0xb8]"),
    0x2e07db3: ("call", "0x2e1f740"),
    0x2e07dbf: ("jne", "0x2e07d80"),
    0x2e08156: ("call", "0x2e1f740"),
    0x2e08161: ("je", "0x2e08617"),
    0x2e1f754: ("mov", "r14, qword ptr [rdi + 0x1c8]"),
    0x2e1f772: ("je", "0x2e1f877"),
    0x2e1f7f7: ("je", "0x2e1f993"),
    0x2e1f818: ("jb", "0x2e1f877"),
    0x2e1f837: ("call", "0x24c87d0"),
    0x2e1f83e: ("jne", "0x2e1f877"),
    0x2e1f848: ("jae", "0x2e1f877"),
    0x2e1f872: ("jmp", "0x2e1f993"),
    0x2e1f881: ("mov", "r14, qword ptr [r12 + 0x1e8]"),
    0x2e1f918: ("je", "0x2e1f993"),
    0x2e1f94e: ("call", "0x24c4f90"),
    0x2e1f958: ("jne", "0x2e1f993"),
    0x2e1f962: ("jae", "0x2e1f993"),
    0x2e1f993: ("mov", "rax, r15"),
    0x2e080db: ("mov", "rax, qword ptr [r13 + 0x38]"),
    0x2e080e2: ("add", "rcx, qword ptr [rax + 0x20]"),
    0x2e082e3: ("cmp", "rbp, 0x4c4b40"),
    0x2e082ea: ("ja", "0x2e08617"),
}
reader["record"](
    [(0x2e07a00, 0x2e08745), (0x2e1f740, 0x2e1f9a5)],
    [(0x2e07da4, 0x2e07dc6), (0x2e08147, 0x2e08167), (0x2e1f740, 0x2e1f9a5),
     (0x2e080db, 0x2e080f8), (0x2e082e3, 0x2e082f0)],
    edges, [(a, -1) for a in edges])
