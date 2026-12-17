"""Static proposal prefix, Linux x86-64 node #115."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
edges = {
    0x2e11a22: ("je", "0x2e11a2c"),
    0x2e11a27: ("call", "0x2e13ea0"),
    0x2e13ec5: ("mov", "rax, qword ptr [rdi + 0x838]"),
    0x2e13ed3: ("je", "0x2e14036"),
    0x2e13ed9: ("mov", "r14, qword ptr [r13 + 0x868]"),
    0x2e13ee0: ("cmp", "r14, qword ptr [r13 + 0x750]"),
    0x2e13ee7: ("jbe", "0x2e14036"),
    0x2e14016: ("mov", "qword ptr [rsp + 0xc0], r14"),
    0x2e14031: ("call", "0x2e08750"),
    0x2e1403d: ("mov", "rdx, qword ptr [r13 + 0xae0]"),
    0x2e14044: ("mov", "rcx, qword ptr [r13 + 0x760]"),
    0x2e1405c: ("cmp", "byte ptr [rsp + 0x250], 0x2e"),
    0x2e14064: ("jne", "0x2e141ec"),
    0x2e14098: ("movd", "xmm3, dword ptr [r13 + 0xbd0]"),
    0x2e140b6: ("jne", "0x2e145a7"),
    0x2e140bc: ("mov", "rax, qword ptr [r13 + 0xaf0]"),
    0x2e140c3: ("cmp", "rax, qword ptr [r13 + 0xae0]"),
    0x2e140ca: ("jae", "0x2e145a7"),
    0x2e140d0: ("mov", "rdx, qword ptr [r13 + 0x760]"),
    0x2e140f3: ("jne", "0x2e142a8"),
    0x2e14137: ("jne", "0x2e1432e"),
    0x2e14199: ("mov", "edx, 0x14"),
    0x2e141c6: ("jmp", "0x2e14346"),
    0x2e141d9: ("jb", "0x2e14591"),
    0x2e14336: ("call", "0x57f54e0"),
    0x2e1433e: ("jne", "0x2e14599"),
    0x2e14344: ("jmp", "0x2e14355"),
}
for pc, slot, target in [(0x2e14056,0x64e86f0,0x595cb30),(0x2e140e5,0x64e64b0,0x595e5c0)]:
    print(next(x for x in r["relocs"].splitlines() if x.startswith(f"{slot:016x} ")
               and "R_X86_64_RELATIVE" in x and x.split()[-1] == f"{target:x}"))
    edges[pc] = ("call", f"qword ptr [rip + {slot-pc-6:#x}]")
r["record"]([(0x2e112f0,0x2e11afb),(0x2e13ea0,0x2e153c9)],
            [(0x2e11a15,0x2e11a2c),(0x2e13ea0,0x2e14355),(0x2e14591,0x2e145b9)],
            edges, [(a,-1) for a in edges])
