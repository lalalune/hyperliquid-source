"""RE-008 #3926. Static #115 retained QC to proposer snapshot and slot."""
from pathlib import Path
import runpy

helper = Path(__file__).resolve().parents[2] / "RE-008-node115-hotstuff-vote-and-qc/ancestor-batch-exclusion/trace.py"
r = runpy.run_path(str(helper))
edges = {
    0x2e0879b: ("cmp", "r14, qword ptr [r15 + 0x750]"),
    0x2e087a2: ("jbe", "0x2e0880a"),
    0x2e087a9: ("lea", "r14, [r15 + 0x720]"),
    0x2e08907: ("movups", "xmm0, xmmword ptr [rbx + 0x40]"),
    0x2e0890b: ("movups", "xmmword ptr [r14 + 0x40], xmm0"),
    0x2e08947: ("call", "0x2e19920"),
    0x2e1994b: ("jb", "0x2e1997c"),
    0x2e19961: ("mov", "qword ptr [rdi + 0xae0], rbp"),
    0x2e199a9: ("mov", "rdx, r14"),
    0x2e199bf: ("cmovne", "rdx, rax"),
    0x2e19e72: ("mov", "rdx, qword ptr [r15 + 0xae0]"),
    0x2e19e90: ("jne", "0x2e19f52"),
    0x2e19ed6: ("jne", "0x2e19fdd"),
    0x2e19f45: ("mov", "byte ptr [r15 + 0xac0], 1"),
    0x595cb41: ("mov", "r15, rcx"),
    0x595cb44: ("mov", "r13, rdx"),
    0x595cb64: ("mov", "rdx, r15"),
    0x595cbb2: ("mov", "rdx, r15"),
    0x595cd20: ("mov", "qword ptr [rsp + 0x1d0], r13"),
    0x595dc35: ("mov", "rax, qword ptr [rsp + 0x1d0]"),
    0x595dc4f: ("div", "rbp"),
    0x595e02c: ("div", "ebp"),
    0x595e760: ("add", "rdx, 0x7d0"),
    0x595e77c: ("lea", "rdx, [r14 - 0xc8]"),
    0x595e78d: ("cmovb", "rdx, rax"),
}
for addr in (0x2e1999a, 0x2e199c3, 0x2e19e79):
    edges[addr] = ("mov", "rcx, qword ptr [r15 + 0x760]")
for slot, target, calls in [
    (0x64e86f0, 0x595cb30, [0x2e199ac, 0x2e199d2, 0x2e19e85]),
    (0x64e8738, 0x595c3a0, [0x595cb67]),
    (0x64e64b0, 0x595e5c0, [0x595cbb5]),
]:
    print(next(x for x in r["relocs"].splitlines() if x.startswith(f"{slot:016x} ")
               and "R_X86_64_RELATIVE" in x and x.split()[-1] == f"{target:x}"))
    for call in calls:
        edges[call] = ("call", f"qword ptr [rip + {slot - call - 6:#x}]")

r["record"](
    [(0x2e08750, 0x2e089f4), (0x2e19920, 0x2e1a118), (0x595cb30, 0x595e5b8),
     (0x595e5c0, 0x595e80a)],
    [(0x2e08761, 0x2e0876b), (0x2e0879b, 0x2e087b0), (0x2e08818, 0x2e08823),
     (0x2e08907, 0x2e0894c), (0x2e19941, 0x2e1997c), (0x2e19993, 0x2e199d8),
     (0x2e19e6b, 0x2e19edc), (0x2e19f39, 0x2e19f4d), (0x595cb41, 0x595cb7a),
     (0x595cbaa, 0x595cbc4), (0x595cd20, 0x595cd28), (0x595dc35, 0x595dc57),
     (0x595e02a, 0x595e064), (0x595e759, 0x595e79b)],
    edges, [(addr, -1) for addr in edges],
)
