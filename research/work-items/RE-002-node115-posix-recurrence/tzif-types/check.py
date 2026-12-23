from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "transition-text"))
from check import check, compare

check([0x161e320, 0x1626220], {
    0x161e922: "movzx edx, byte ptr [r11 + 4]", 0x161e927: "cmp dl, 2",
    0x161e930: "movzx edi, byte ptr [r11 + 5]",
    0x161e935: "cmp qword ptr [rsp + 0xd0], rdi", 0x161e95b: "add r11, 6",
    0x161e95f: "bswap esi", 0x161e980: "cmp byte ptr [r8 + rdi], 0",
    0x161e99d: "cmp rax, rdi", 0x161e9c9: "call 0x1626220",
    0x161e9d6: "cmp al, 0x10", 0x1626225: "neg edi", 0x1626227: "jno 0x1626240",
    0x1626243: "je 0x16262fd", 0x162624d: "lea rdi, [r8 - 3]",
    0x1626251: "cmp rdi, 4", 0x1626255: "ja 0x162630b",
    0x1626262: "cmp r9b, 0xa", 0x162626b: "and r9b, 0xdf",
    0x1626273: "cmp r9b, 0x1a", 0x1626279: "cmp rdi, 0x2d",
    0x162627f: "cmp edi, 0x2b", 0x16262fd: "mov dword ptr [rax + 4], esi",
    0x1626304: "mov byte ptr [rax + 0x11], dl",
    0x161eb80: "mov dl, 1", 0x161eb84: "cmp byte ptr [rdi], 0",
    0x161eb87: "sete dl", 0x161eb9c: "xor edi, edi",
    0x161ebac: "cmp byte ptr [r15], 1", 0x161ebb0: "sete dil",
    0x161ebbb: "jne 0x161ec95",
})
compare(here)
