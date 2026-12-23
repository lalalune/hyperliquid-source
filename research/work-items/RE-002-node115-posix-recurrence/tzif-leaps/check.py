from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "transition-text"))
from check import check, compare

check([0x161e320, 0x1626d20, 0x1626890], {
    0x161ec4d: "bswap r14", 0x161ec50: "bswap ebp",
    0x161ecd8: "bswap ebx", 0x161ecda: "movsxd rax, ebx", 0x161ece0: "bswap r14d",
    0x161efa2: "call 0x1626d20", 0x1626e29: "cmp qword ptr [r14], 0",
    0x1626e2d: "js 0x1626e5a", 0x1626e3c: "cmp r9d, 1",
    0x1626eef: "cmovo r9d, r10d", 0x1626ef3: "cmp r9d, 1",
    0x1626f4f: "sub rbp, r15", 0x1626f52: "cmovo rbp, r12",
    0x1626f6e: "sub r15d, r12d", 0x1626f71: "cmovo r15d, r13d",
    0x1626f8e: "cmovo r15d, r12d", 0x1626f92: "cmp rbp, 0x24e9ff",
    0x1626f9c: "jl 0x1626e5a", 0x1626fa2: "cmp r15d, 1", 0x1626fa6: "je 0x1626f10",
    0x16268a9: "je 0x162697d", 0x16268c7: "mov r10, rdx",
    0x16268d0: "cmp r10, qword ptr [rbx - 8]", 0x16268d4: "jl 0x16268eb",
    0x16268d6: "movsxd r10, dword ptr [rbx]", 0x16268d9: "add r10, rdx",
    0x16268dc: "jo 0x1626a29", 0x16268e2: "add rbx, 0x10",
    0x16268e9: "jne 0x16268d0", 0x16268f5: "cmp r10, qword ptr [r11 - 0x10]",
})
compare(here)
