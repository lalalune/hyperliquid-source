"""RE-008 static vote history linkage, from repository root."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
for slot, target in [(0x64e64b0, 0x595e5c0), (0x64e86e8, 0x4d3e310)]:
    line = next(x for x in r["relocs"].splitlines() if x.startswith(f"{slot:016x} "))
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{target:x}"]
    print(line)

helpers = [(0x595e5c0, 0x595e80a), (0x4dce480, 0x4dce577),
           (0x57f35c0, 0x57f36aa), (0x4d3e310, 0x4d3e3f2), (0x57f54e0, 0x57f56ab)]
edges = {
    0x2e083f3: ("mov", "rdx, qword ptr [rsp + 0x480]"),
    0x2e0840d: ("call", "qword ptr [rip + 0x36de09d]"),
    0x2e08413: ("cmp", "byte ptr [rsp + 0x3f8], 0x2e"),
    0x2e0841b: ("jne", "0x2e0855c"),
    0x2e08421: ("lea", "rax, [rbx + 0xbc0]"),
    0x2e0844f: ("call", "qword ptr [rip + 0x36e0293]"),
    0x2e08457: ("je", "0x2e08569"),
    0x2e08464: ("jne", "0x2e08569"),
    0x595e5fb: ("add", "rdx, 0x7d0"),
    0x595e648: ("jb", "0x595e772"),
    0x595e77c: ("lea", "rdx, [r14 - 0xc8]"),
    0x595e78d: ("cmovb", "rdx, rax"),
    0x595e796: ("call", "0x4dce480"),
    0x595e7e5: ("mov", "byte ptr [rbx], 0x2e"),
    0x595e7f5: ("mov", "byte ptr [rbx], 0x28"),
    0x4d3e379: ("mov", "edx, 0x14"),
    0x4d3e3d0: ("call", "0x57f54e0"),
    0x4d3e3d8: ("sete", "al"),
}
r["record"]([(0x2e07a00, 0x2e08745)] + helpers,
            [(0x2e083d5, 0x2e0846a), (0x2e0855c, 0x2e0859d)] + helpers,
            edges, [(a, -1) for a in edges])
