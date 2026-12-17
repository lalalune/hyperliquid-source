"""Static caller, stake and count thresholds, TC and proposal handoff."""
from pathlib import Path
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
for slot, target in [(0x64e64b0,0x595e5c0),(0x64e8780,0x595bc40),
                     (0x64e6a98,0x4d3e1a0),(0x64e8788,0x5960010)]:
    print(next(x for x in r["relocs"].splitlines() if x.startswith(f"{slot:016x} ")
               and "R_X86_64_RELATIVE" in x and x.split()[-1] == f"{target:x}"))

edges = {
    0x2e097af: ("mov", "rsi, r15"),
    0x2e097b2: ("call", "0x2e112f0"),
    0x2e11307: ("mov", "rcx, qword ptr [rsi + 0x818]"),
    0x2e115b1: ("cmp", "r13, rax"),
    0x2e115b4: ("cmovbe", "r15, rdx"),
    0x2e115d3: ("mov", "rdx, qword ptr [r15 + 0x40]"),
    0x2e115ed: ("jne", "0x2e1163a"),
    0x2e11671: ("mov", "byte ptr [rbx], al"),
    0x2e11677: ("jmp", "0x2e11ab6"),
    0x2e1173e: ("call", "0x22bce50"),
    0x2e117c0: ("call", "0x4e44c00"),
    0x2e1188e: ("call", "0x4e406f0"),
    0x595bc65: ("je", "0x595bca1"),
    0x4d3e2ee: ("mov", "edx, 3"),
    0x4d3e2f6: ("mul", "rdx"),
    0x4d3e2fc: ("cmp", "rcx, rax"),
    0x4d3e2ff: ("sbb", "rsi, rdx"),
    0x4d3e302: ("setb", "al"),
    0x595c038: ("mulsd", "xmm0, xmm1"),
    0x595c03c: ("ucomisd", "xmm3, xmm0"),
    0x595c040: ("seta", "al"),
    0x2e118c2: ("mov", "r12d, eax"),
    0x2e118cd: ("je", "0x2e118f2"),
    0x2e118dc: ("mul", "rcx"),
    0x2e118df: ("jo", "0x2e11ac8"),
    0x2e11ad2: ("ja", "0x2e118ea"),
    0x2e118e8: ("jbe", "0x2e118f2"),
    0x2e118ed: ("call", "0x2e154e0"),
    0x2e118f5: ("je", "0x2e11a2c"),
    0x2e11917: ("mov", "qword ptr [r14 + 0x818], 0"),
    0x2e119c2: ("mov", "rsi, qword ptr [r14 + 0xae0]"),
    0x2e119ea: ("je", "0x2e11a2c"),
    0x2e11a05: ("mov", "rsi, qword ptr [rsp + 0x138]"),
    0x2e11a1b: ("call", "0x2e19920"),
    0x2e11a22: ("je", "0x2e11a2c"),
    0x2e11a27: ("call", "0x2e13ea0"),
}
for pc, slot in [(0x2e115e1,0x64e64b0),(0x2e118bc,0x64e8780),
                 (0x595bc5d,0x64e6a98),(0x2e119d9,0x64e8788)]:
    edges[pc] = ("call", f"qword ptr [rip + {slot-pc-6:#x}]")
r["record"]([(0x2e08b90,0x2e098d2),(0x2e112f0,0x2e11afb),
             (0x595bc40,0x595c268),(0x4d3e1a0,0x4d3e30d),(0x5960010,0x5960381)],
            [(0x2e097aa,0x2e097b7),(0x2e112f0,0x2e11316),(0x2e115a3,0x2e115fe),
             (0x2e1163a,0x2e1167c),(0x2e1173e,0x2e117c5),(0x2e11884,0x2e11938),
             (0x2e119bd,0x2e11a2f),(0x2e11ac8,0x2e11add),(0x595bc40,0x595bcd4),
             (0x595c009,0x595c043),(0x4d3e2df,0x4d3e30d)],
            edges, [(a,-1) for a in edges])
