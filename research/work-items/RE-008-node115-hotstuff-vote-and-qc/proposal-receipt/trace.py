"""RE-008 #3926. Static proposal receipt checks from repository root."""
from pathlib import Path
import runpy

packet = Path(__file__).resolve().parents[1]
elf = runpy.run_path(str(packet / "ancestor-batch-exclusion/trace.py"))
print(next(x for x in elf["relocs"].splitlines()
           if x.startswith("00000000064df508 ") and "memcpy@" in x))
table = 0x61612c
entry = elf["data"][table + 8:table + 12]  # .rodata VA equals file offset
target = table + int.from_bytes(entry, "little", signed=True)
print("event table", hex(table), "index 2", entry.hex(), hex(target))
if target != 0x2e0b351:
    raise ValueError("wrong event arm")

edges = {
    0x59d6ff1: ("jbe", "0x59d7078"),
    0x59d6ffe: ("jae", "0x59d7078"),
    0x2e0b488: ("cmove", "rcx, rax"),
    0x2e0b499: ("cmovne", "r12, rax"),
    0x2e0eee4: ("call", "0x2786870"),
    0x2e0eefb: ("je", "0x2e0f3d0"),
    0x2e0ef53: ("cmove", "rax, rdx"),
    0x2e0ef83: ("cmove", "rdi, r11"),
    0x2e0efc2: ("cmove", "rdi, r14"),
    0x2e0efe4: ("cmove", "rax, r8"),
    0x2e0f2f1: ("cmove", "rdx, rcx"),
    0x2e0f2fd: ("cmovne", "rcx, rdx"),
    0x2e0f387: ("call", "0x2e08750"),
    0x2e0f3bd: ("call", "0x2e1da10"),
    0x2e0f3ca: ("je", "0x2e1026f"),
    0x2e102a7: ("cmovb", "r12, rdx"),
    0x2e102ae: ("cmovbe", "r12, rcx"),
    0x2e087a2: ("jbe", "0x2e0880a"),
    0x2e0881e: ("call", "0x2e19920"),
    0x2e08947: ("call", "0x2e19920"),
    0x2e1994b: ("jb", "0x2e1997c"),
}
# Invert branch conditions or perturb the rel32 call target on instruction copies.
mutations = [(a, 2 if op.startswith("cmov") else
              1 if op == "call" or a in (0x59d6ff1, 0x2e0eefb, 0x2e0f3ca) else 0)
             for a, (op, _) in edges.items()]
elf["record"](
    [(0x2e098e0, 0x2e11140), (0x59d6b80, 0x59d70ab),
     (0x2e08750, 0x2e089f4), (0x2e19920, 0x2e1a118), (0x2e1da10, 0x2e1f73c)],
    [(0x2e0a47e, 0x2e0a48e), (0x2e0b351, 0x2e0b361), (0x2e0b452, 0x2e0b4ab),
     (0x2e0ecc4, 0x2e0ecd5), (0x2e0edb5, 0x2e0edbb), (0x59d6fa5, 0x59d7000),
     (0x2e0eeb3, 0x2e0f0a3), (0x2e0f2aa, 0x2e0f3e2),
     (0x2e08761, 0x2e087b0), (0x2e0880a, 0x2e08823), (0x2e08932, 0x2e0894c),
     (0x2e19931, 0x2e19986), (0x2e19dd0, 0x2e19de5),
     (0x2e1dc9a, 0x2e1dca2), (0x2e1f12f, 0x2e1f13c), (0x2e1df0d, 0x2e1df48),
     (0x2e1026f, 0x2e102ba), (0x2e0b60e, 0x2e0b617)],
    edges, mutations,
)
