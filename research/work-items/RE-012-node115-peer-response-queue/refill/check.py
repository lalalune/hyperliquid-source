"""Check caller data flow on the normal empty-route continuation."""
from pathlib import Path
import sys
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "draw"))
from check import frame, decode, controls, decoder, span

frame(0x2cc1120, 0x2cc971b)
frame(0x2486360, 0x2486782)
ops = decode([(0x2cc20a7, 0x2cc2137), (0x2cc48e0, 0x2cc4945),
              (0x2cc49e2, 0x2cc4dd6), (0x2486360, 0x248639a)])
# Verify the direct branch entries across the complete caller.
edges = []
for op in decoder.disasm(span(0x2cc1120, 0x2cc971b), 0x2cc1120):
    if op.mnemonic.startswith("j") and op.op_str == "0x2cc48e0":
        edges.append(op.address)
    if 0x2cc49ef <= op.address < 0x2cc4dd6:
        assert not {"r13", "r13d", "r13w", "r13b"} & {
            op.reg_name(r) for r in op.regs_access()[1]}
assert op.address + op.size == 0x2cc971b
assert edges == [0x2cc4dc3, 0x2cc4dd1]
print("direct branches to reset", *map(hex, edges))
controls(ops, {
    0x2cc20a7: "lea r13, [r15 + 0xb8]",
    0x2cc20ce: "lea rax, [rdi + 0x10]",
    0x2cc20d2: "mov qword ptr [r15 + 0xe8], rax",
    0x2cc49e9: "jne 0x2cc4e3f",
    0x2cc4dbe: "cmp qword ptr [r13 + 0x18], 0",
    0x2cc4dc3: "je 0x2cc48e0",
    0x2cc4dc9: "mov qword ptr [r13 + 0x18], 0",
    0x2cc4dd1: "jmp 0x2cc48e0",
    0x2cc48e4: "mov qword ptr [rax + 0xc8], 0",
    0x2cc48ef: "mov rax, qword ptr [rax + 0xe8]",
    0x2cc48f6: "mov rsi, qword ptr [rax + 8]",
    0x2cc48fa: "mov rax, qword ptr [rax + 0x10]",
    0x2cc48fe: "lea rdx, [rsi + rax*4]",
    0x2cc4902: "mov rdi, r13",
    0x2cc4905: "call 0x2486360",
    0x2486377: "shr r15, 2",
    0x2cc493b: "cmp rbx, 2",
    0x2cc493f: "jb 0x2cc49d4",
}, [(a, -1) for a in (0x2cc20ce, 0x2cc4dc3, 0x2cc4dc9, 0x2cc48e4,
                       0x2cc48f6, 0x2cc48fa, 0x2cc48fe, 0x2cc4905)])
src = Path("src/node115-peer-queue/refill.rs")
print(src, sha256(src.read_bytes()).hexdigest())
print("head/size cases", sum(c*(c+2) for c in range(1,17)))
