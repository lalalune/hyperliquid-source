from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "transition-text"))
from check import check, compare

check([0x161e320, 0x1626d20, 0x1626890], {
    0x161e730: "bswap r12", 0x161e75b: "movzx ebx, byte ptr [rax + r14]",
    0x161e790: "bswap r12d", 0x161e793: "movsxd rax, r12d",
    0x161e7bf: "movzx ebx, byte ptr [rax + r14]", 0x161efa2: "call 0x1626d20",
    0x1626df4: "cmp qword ptr [rdi - 8], rsi", 0x1626df8: "jae 0x1626e55",
    0x1626e03: "cmp r15, qword ptr [rdi]", 0x1626e06: "jl 0x1626de0",
    0x1626de0: "add rdi, 0x10", 0x16268a9: "je 0x162697d",
    0x16268bd: "je 0x16268eb", 0x16268f5: "cmp r10, qword ptr [r11 - 0x10]",
    0x16268f9: "jge 0x1626999", 0x1626923: "cmp qword ptr [r9 + r14], r10",
    0x1626927: "cmovg rdx, r11", 0x1626942: "je 0x162694d",
    0x1626944: "setl cl", 0x162694a: "add rdx, rcx", 0x1626952: "sete cl",
    0x1626955: "add rcx, rdx", 0x1626958: "je 0x16269e6", 0x162695e: "dec rcx",
    0x16269e6: "xor eax, eax", 0x16269ed: "shl rax, 4",
    0x16269f1: "add r8, rax", 0x16269f8: "mov byte ptr [rdi], 0x10",
    0x162696e: "mov rax, qword ptr [r9 + rcx + 8]",
    0x1626999: "cmp byte ptr [rcx + 0x75], 3",
    0x162699f: "mov rax, qword ptr [r11 - 8]",
})
compare(here)
