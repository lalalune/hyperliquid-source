"""Static RE-008 vote construction, certificate and leader linkage."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
for slot, target in [(0x64e86e0, 0x59608b0), (0x64e64b0, 0x595e5c0), (0x64e86f0, 0x595cb30)]:
    line = next(x for x in r["relocs"].splitlines() if x.startswith(f"{slot:016x} "))
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{target:x}"]
    print(line)

helpers = [(0x59608b0, 0x5960987), (0x2786530, 0x27865c1)]
edges = {
    0x2e07dd7: ("jne", "0x2e07ddf"),
    0x2e07ded: ("cmove", "rax, rcx"),
    0x2e07df1: ("movups", "xmm0, xmmword ptr [rax + 0x48]"),
    0x2e07df5: ("movups", "xmm1, xmmword ptr [rax + 0x58]"),
    0x2e083ed: ("call", "qword ptr [rip + 0x36e02ed]"),
    0x59608dc: ("cmove", "rsi, rax"),
    0x59608f3: ("cmovne", "rax, rsi"),
    0x59608f7: ("cmovne", "r9, r8"),
    0x596090b: ("cmove", "r15, rcx"),
    0x5960913: ("mov", "r12, qword ptr [rax + 0x30]"),
    0x5960917: ("mov", "rdi, qword ptr [rax + 0x38]"),
    0x596091e: ("cmove", "rdi, rcx"),
    0x5960922: ("lea", "rcx, [rax + 0x40]"),
    0x5960929: ("cmove", "rcx, rsi"),
    0x5960972: ("mov", "qword ptr [r14 + 0x40], r13"),
    0x2e083f3: ("mov", "rdx, qword ptr [rsp + 0x480]"),
    0x2e084c1: ("call", "0x2786530"),
    0x2786585: ("movups", "xmmword ptr [r15 + 0x40], xmm0"),
    0x2e084e5: ("add", "rax, 2"),
    0x2e084f4: ("mov", "rcx, qword ptr [rsp + 0x4e0]"),
    0x2e08507: ("call", "qword ptr [rip + 0x36e01e3]"),
}
r["record"]([(0x2e07a00, 0x2e08745), (0x59d6b80, 0x59d70ab)] + helpers,
            [(0x2e07d1c, 0x2e07d46), (0x2e07dc6, 0x2e07e2f),
             (0x2e083d5, 0x2e0841b), (0x2e084aa, 0x2e0852a),
             (0x59d6b9a, 0x59d6c21)] + helpers,
            edges, [(a, -1) for a in edges])
