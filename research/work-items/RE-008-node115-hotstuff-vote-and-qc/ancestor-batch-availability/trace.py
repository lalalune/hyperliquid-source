"""Pin per-header batch lookup, fallback, and vote exits on #115."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
r["record"](
    [(0x2e07a00, 0x2e08745), (0x2e1f740, 0x2e1f9a5),
     (0x2e20050, 0x2e20afe)],
    [(0x2e07d19, 0x2e07dc6), (0x2e07f4e, 0x2e07f5d),
     (0x2e07f73, 0x2e0806a), (0x2e08127, 0x2e08167),
     (0x2e1f740, 0x2e1f9a5)],
    {0x2e07d40: ("jbe", "0x2e07f5d"),
     0x2e07d6f: ("shl", "r12, 5"),
     0x2e07d83: ("je", "0x2e07dc6"),
     0x2e07db3: ("call", "0x2e1f740"),
     0x2e07db8: ("add", "r13, 0x20"),
     0x2e07dbf: ("jne", "0x2e07d80"),
     0x2e07dc1: ("jmp", "0x2e07f73"),
     0x2e07f57: ("jne", "0x2e07d1c"),
     0x2e07f95: ("call", "0x2e20050"),
     0x2e08156: ("call", "0x2e1f740"),
     0x2e1f83e: ("jne", "0x2e1f877"),
     0x2e1f958: ("jne", "0x2e1f993")},
    [(0x2e07d40, 1), (0x2e07d6f, 3), (0x2e07d83, 0),
     (0x2e07db3, 1), (0x2e07db8, 3), (0x2e07dbf, 0),
     (0x2e07dc1, 1), (0x2e07f57, 1), (0x2e07f95, 1),
     (0x2e08156, 1), (0x2e1f83e, 0), (0x2e1f958, 0)])
