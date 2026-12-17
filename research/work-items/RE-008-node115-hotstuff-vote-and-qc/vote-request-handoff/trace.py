"""Run at repo root. No captured execution."""
from pathlib import Path
import runpy

reader = runpy.run_path(str(Path(__file__).resolve().parent.parent / "ancestor-batch-exclusion/trace.py"))
assert __debug__
edges = {
    0x2e07a51: ("lea","rcx, [rbx + 0xb9c]"),
    0x2e07d11: ("lea","rdi, [rsp + 0x1f8]"),
    0x2e07d62: ("call","0x57e8d40"),
    0x57e8f93: ("movups","xmmword ptr [r14], xmm0"),
    0x2e07db3: ("call","0x2e1f740"),
    0x2e07dc1: ("jmp","0x2e07f73"),
    0x2e07f51: ("mov","rbp, rax"),
    0x2e07f80: ("lea","rcx, [rsp + 0x1f8]"),
    0x2e07f8f: ("mov","r8d, 3"),
    0x2e07f95: ("call","0x2e20050"),
    0x2e20079: ("mov","rax, qword ptr [rsi + 0x2c8]"),
    0x2e2094b: ("mov","qword ptr [rcx + 0x28], rax"),
    0x2e20967: ("mov","eax, 1"),
    0x2e07fa2: ("je","0x2e08058"),
    0x2e07fcf: ("movabs","r12, 0x8000000000000001"),
    0x2e08004: ("add","r12, 6"),
    0x2e0802d: ("imul","rdi, r14, 0x178"),
    0x2e08051: ("mov","qword ptr [rbx + 0x3d0], r14"),
}
reader["record"](
    [(0x2e07a00,0x2e08745),(0x57e8d40,0x57e907f),(0x2e20050,0x2e20afe)],
    [(0x2e07a51,0x2e07a67),(0x2e07d06,0x2e07dc6),(0x2e07f1a,0x2e08058),
     (0x57e8d40,0x57e8d54),(0x57e8f8e,0x57e8f97),
     (0x2e20050,0x2e200a7),(0x2e2093b,0x2e20977)],
    edges, [(address,-1) for address in edges])
