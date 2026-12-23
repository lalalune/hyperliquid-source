from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "transition-text"))
from check import check, compare

check([0x161e320, 0x161de30, 0x161f180], {
    0x161e36a: "mov edx, 1", 0x161e36f: "call 0x161de30",
    0x161e39a: "je 0x161e3ff", 0x161e3ff: "cmp qword ptr [rsp + 0x1a0], 0",
    0x161e408: "je 0x161e541", 0x161e3ac: "xor edx, edx",
    0x161e3ae: "call 0x161de30", 0x161e430: "mov qword ptr [rsp + 0x60], rax",
    0x161ed8d: "cmp byte ptr [rsp + 0x60], 2", 0x161ed9d: "call 0x16234e0",
    0x161de8e: "cmp dword ptr [r8], 0x66695a54",
    0x161dec1: "test ebp, ebp", 0x161dec5: "cmp ebp, 0x33", 0x161deca: "cmp ebp, 0x32",
    0x161df0b: "cmp r9, 0xf", 0x161dfa3: "call 0x161f180",
    0x161dfc8: "call 0x161f180", 0x161dfed: "call 0x161f180", 0x161e013: "call 0x161f180",
    0x161f184: "cmp rcx, 4", 0x161f1c2: "bswap eax",
    0x161e033: "test r15, r15", 0x161e045: "test eax, eax",
    0x161e053: "bswap r13d", 0x161e058: "cmp r13d, esi", 0x161e05b: "jne 0x161dee4",
    0x161e069: "bswap r15d", 0x161e06e: "cmp r15d, esi", 0x161e071: "jne 0x161dee4",
    0x161e07b: "xor cl, 3", 0x161e083: "shl rdx, cl",
    0x161e08a: "sub r8, rdx", 0x161e0b5: "sub r8, qword ptr [rsp + 0x40]",
    0x161e0e2: "lea r10, [rsi + rsi]", 0x161e0e6: "lea r10, [r10 + r10*2]",
    0x161e0ea: "sub r8, r10", 0x161e114: "sub r8, rax",
    0x161e15d: "add r12, 4", 0x161e161: "imul r12, qword ptr [rsp + 0x60]",
    0x161e16c: "sub r8, r12", 0x161e1ba: "sub r8, r9", 0x161e1f2: "sub r8, r9",
})
compare(here)
