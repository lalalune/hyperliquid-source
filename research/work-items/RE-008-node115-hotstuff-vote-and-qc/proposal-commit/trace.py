"""RE-008 #3926. Check both normal returns from proposal registration on #115."""
from pathlib import Path
import runpy

packet = Path(__file__).resolve().parents[1]
elf = runpy.run_path(str(packet / "ancestor-batch-exclusion/trace.py"))
print(next(line for line in elf["relocs"].splitlines()
           if line.startswith("00000000064df508 ") and "memcpy@" in line))

# (instruction, operands, byte to perturb on a copy)
checks = {
    0x2e0f383: ("mov", "rdi, qword ptr [rsp]", 0),
    0x2e0f387: ("call", "0x2e08750", 1),
    0x2e0f3bd: ("call", "0x2e1da10", 1),
    0x2e0f3c2: ("cmp", "byte ptr [rsp + 0x220], 0", 7),
    0x2e0f3ca: ("je", "0x2e1026f", 1),
    0x2e0f3d8: ("call", "0x2dfa490", 1),
    0x2e0f3dd: ("jmp", "0x2e0b60e", 1),
    0x2e10273: ("lea", "rsi, [rax + 0x988]", 3),
    0x2e102b2: ("mov", "qword ptr [rax], r12", 2),
    0x2e102b5: ("jmp", "0x2e0b60e", 1),
    0x2e0b60e: ("mov", "rdi, qword ptr [rsp]", 0),
    0x2e0b612: ("call", "0x2e157c0", 1),
    0x2e0b617: ("jmp", "0x2e0f46b", 1),
    0x2e15808: ("movups", "xmm0, xmmword ptr [rdi + 0x768]", 3),
    0x2e1580f: ("movups", "xmm1, xmmword ptr [rdi + 0x778]", 3),
    0x2e15a68: ("call", "0x2e20050", 1),
    0x2e15d4a: ("jne", "0x2e1662a", 1),
    0x2e15e53: ("jbe", "0x2e16ca9", 1),
    0x2e19040: ("je", "0x2e16cbe", 1),
}
elf["record"](
    [(0x2e098e0, 0x2e11140), (0x2e1da10, 0x2e1f73c), (0x2e157c0, 0x2e197f5)],
    [(0x2e0b4c9, 0x2e0b509), (0x2e0e383, 0x2e0e39c),
     (0x2e0b54e, 0x2e0b554), (0x2e0b5d3, 0x2e0b60e),
     (0x2e0eee4, 0x2e0ef01), (0x2e0f37e, 0x2e0f3e2),
     (0x2e1dbee, 0x2e1dc05), (0x2e1dc9a, 0x2e1dca2),
     (0x2e1f12f, 0x2e1f13c), (0x2e1df0d, 0x2e1df48),
     (0x2e1026f, 0x2e102ba), (0x2e0b60e, 0x2e0b61c),
     (0x2e157dd, 0x2e1586d), (0x2e159ed, 0x2e159f9),
     (0x2e15a60, 0x2e15a6d), (0x2e15cfa, 0x2e15d50),
     (0x2e15e38, 0x2e15e59), (0x2e1903d, 0x2e19046)],
    {va: row[:2] for va, row in checks.items()},
    [(va, row[2]) for va, row in checks.items()],
)
