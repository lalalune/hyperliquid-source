"""Static node #115 QC retention and round advance."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
print(next(x for x in r["relocs"].splitlines() if x.startswith("00000000064df508 ") and "memcpy@" in x))
edges = {
    0x2e09074: ("call", "0x2e08750"),
    0x2e0907b: ("je", "0x2e090f7"),
    0x2e08767: ("mov", "r14, qword ptr [rsi + 0x30]"),
    0x2e08772: ("movups", "xmm0, xmmword ptr [rsi + 0x48]"),
    0x2e08776: ("movups", "xmm1, xmmword ptr [rsi + 0x58]"),
    0x2e0878c: ("call", "0x2e1fe30"),
    0x2e0879b: ("cmp", "r14, qword ptr [r15 + 0x750]"),
    0x2e087a2: ("jbe", "0x2e0880a"),
    0x2e087a9: ("lea", "r14, [r15 + 0x720]"),
    0x2e0881e: ("call", "0x2e19920"),
    0x2e08947: ("call", "0x2e19920"),
    0x2e1ff5d: ("cmp", "eax, 0xffff"),
    0x2e1ff62: ("je", "0x2e2003a"),
    0x2e1994b: ("jb", "0x2e1997c"),
    0x2e1995d: ("cmovne", "rbp, rax"),
    0x2e19dd7: ("mov", "edx, 0x90"),
    0x2e19df0: ("mov", "word ptr [r15 + 0x8d0], 0"),
    0x2e19fe0: ("setae", "al"),
}
# Pair each incoming load and outgoing store by register and displacement.
for load, store, reg, offset in [
    (0x2e08910, 0x2e0892e, "xmm0", 0),
    (0x2e08913, 0x2e08929, "xmm1", 16),
    (0x2e08917, 0x2e08924, "xmm2", 32),
    (0x2e0891b, 0x2e0891f, "xmm3", 48),
    (0x2e08907, 0x2e0890b, "xmm0", 64),
    (0x2e088fe, 0x2e08902, "xmm0", 80),
    (0x2e088f6, 0x2e088fa, "rax", 96),
]:
    op, width = ("mov", "qword") if reg == "rax" else ("movups", "xmmword")
    disp = f" + {offset:#x}" if offset else ""
    edges[load] = (op, f"{reg}, {width} ptr [rbx{disp}]")
    edges[store] = (op, f"{width} ptr [r14{disp}], {reg}")
qc = (0x2e08750, 0x2e089f4)
r["record"]([qc, (0x2e08b90, 0x2e098d2), (0x2e1fe30, 0x2e20047), (0x2e19920, 0x2e1a118)],
            [(0x2e09001, 0x2e09085), qc, (0x2e1ff29, 0x2e1ff68),
             (0x2e19920, 0x2e1997c), (0x2e19dad, 0x2e19dfa), (0x2e19fdd, 0x2e19ff5)],
            edges, [(a, -1) for a in edges])
