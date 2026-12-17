"""Static #115 handler and unsigned conditional moves, no captured execution."""
from pathlib import Path
from itertools import product
import runpy

r = runpy.run_path(str(Path(__file__).resolve().parents[1] / "ancestor-batch-exclusion/trace.py"))
print(next(x for x in r["relocs"].splitlines() if x.startswith("00000000064df508 ") and "memcpy@" in x))
edges = {
    0x2e08ba7: ("mov", "eax, dword ptr [rdx + 0x90]"),
    0x2e08bb4: ("movups", "xmm0, xmmword ptr [rdx + 0x80]"),
    0x2e08c69: ("mov", "edx, 0x14"),
    0x2e08ca3: ("je", "0x2e08d28"),
    0x2e08ced: ("call", "0x24cbe80"),
    0x2e08d19: ("imul", "rcx, rdx, 0xf8"),
    0x2e08d28: ("mov", "rax, qword ptr [rbp + 0x30]"),
    0x2e08d2c: ("cmp", "rax, qword ptr [r14 + 0x30]"),
    0x2e08d30: ("jbe", "0x2e08f18"),
    0x2e08d5e: ("call", "0x2786a20"),
    0x2e08dcc: ("jne", "0x2e08e13"),
    0x2786b79: ("mov", "edx, 0xe0"),
    0x2e08e86: ("movups", "xmm0, xmmword ptr [rsp + 0x320]"),
    0x2e08e93: ("mov", "eax, dword ptr [rsp + 0x330]"),
    0x2e08ea1: ("mov", "r12, qword ptr [rsp + 0x318]"),
    0x2e09074: ("call", "0x2e08750"),
    0x2e0907b: ("je", "0x2e090f7"),
    0x2e090f7: ("lea", "rsi, [r15 + 0x988]"),
    0x2e09103: ("lea", "rdx, [rsp + 0x30]"),
    0x2e09108: ("call", "0x2dbab40"),
    0x2e09112: ("call", "0x2421f40"),
    0x2421fa1: ("xor", "edx, edx"),
    0x2421fd4: ("mov", "qword ptr [rsp + 0x18], 0"),
    0x2e09117: ("mov", "rcx, qword ptr [rax]"),
    0x2e0911a: ("mov", "rdx, qword ptr [r15 + 0xae0]"),
    0x2e09121: ("cmp", "rdx, r12"),
    0x2e09124: ("cmovb", "r12, rdx"),
    0x2e09128: ("cmp", "r12, rcx"),
    0x2e0912b: ("cmovbe", "r12, rcx"),
    0x2e0912f: ("mov", "qword ptr [rax], r12"),
    0x2e09324: ("call", "0x24cbe80"),
    0x2e093d6: ("je", "0x2e09454"),
    0x2e09410: ("call", "0x24bab70"),
    0x2e0949e: ("jmp", "0x2e09605"),
    0x2e09619: ("mov", "edx, 0xe0"),
    0x2e097b2: ("call", "0x2e112f0"),
}
r["record"]([(0x2e08b90,0x2e098d2),(0x2786a20,0x2786d57),(0x2421f40,0x242203f),
             (0x2dbab40,0x2dbaf8f),(0x24cbe80,0x24cc05d)],
            [(0x2e08b90,0x2e08ecb),(0x2e08f18,0x2e08f20),(0x2786b6f,0x2786b8f),
             (0x2e09001,0x2e09085),(0x2e090f7,0x2e0917d),(0x2421f40,0x2422026),
             (0x24cbf10,0x24cc05d),(0x2e09307,0x2e09343),(0x2e093b7,0x2e0941a),
             (0x2e09454,0x2e094a3),(0x2e09580,0x2e09627),(0x2e097aa,0x2e097b7)],
            edges, [(a,-1) for a in edges])
start = 0x2e09121
off = start-r["va"]+r["offset"]
ops = list(r["decoder"].disasm(r["data"][off:off+14], start))
for local, remote, old in product([0,1,251,400,900,2**63,2**64-1], repeat=3):
    reg = dict(rdx=local, r12=remote, rcx=old)
    for op in ops:
        dst, src = op.op_str.split(", ")
        if op.mnemonic == "cmp":
            carry, zero = reg[dst] < reg[src], reg[dst] == reg[src]
        elif carry or (op.mnemonic == "cmovbe" and zero):
            reg[dst] = reg[src]
    assert reg["r12"] == max(old, min(local, remote))
print("343 unsigned comparisons passed")
