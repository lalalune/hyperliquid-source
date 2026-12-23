from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "transition-text"))
from check import check, compare

check([0x161e320, 0x16264a0, 0x16234e0, 0x1623100, 0x16233b0, 0x1626220], {
    0x161ed8b: "xor ecx, ecx", 0x161ed8d: "cmp byte ptr [rsp + 0x60], 2",
    0x161ed92: "sete cl", 0x161ed9d: "call 0x16234e0",
    0x16266ad: "xor ecx, ecx", 0x16266af: "call 0x16234e0",
    0x1623512: "call 0x1623100", 0x1623535: "call 0x16233b0",
    0x162355e: "call 0x1623100", 0x1623591: "cmp byte ptr [rcx], 0x2c",
    0x16235a2: "add r13d, 0xfffff1f0", 0x16235da: "neg ebp",
    0x16235ef: "call 0x1626220", 0x1623655: "call 0x16233b0",
    0x16236cd: "call 0x1624650", 0x1623781: "call 0x1624650",
    0x162378e: "cmp qword ptr [rsp + 0x28], 0", 0x16237df: "neg ebp",
    0x1623801: "call 0x1626220", 0x1623812: "neg r13d", 0x162383f: "call 0x1626220",
    0x1623114: "cmp byte ptr [rax], 0x3c", 0x1623150: "cmp byte ptr [rax + r9 + 1], 0x3e",
    0x162340a: "call 0x1623280", 0x162341b: "cmp eax, 0x19",
    0x1623424: "cmp ecx, 0x3c", 0x162342d: "cmp edx, 0x3c",
    0x162624d: "lea rdi, [r8 - 3]", 0x1626251: "cmp rdi, 4",
    0x1626262: "cmp r9b, 0xa", 0x1626273: "cmp r9b, 0x1a",
    0x1626279: "cmp rdi, 0x2d", 0x162627f: "cmp edi, 0x2b",
})
compare(here)
