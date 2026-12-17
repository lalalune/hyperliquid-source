"""Static #115 proposal timestamp slice. Run from the repository root."""
from fractions import Fraction
from pathlib import Path
import re
import runpy
import struct

packet = Path(__file__).resolve().parents[1]
elf = runpy.run_path(str(packet / "ancestor-batch-exclusion/trace.py"))
data = elf["data"]
# Resolve RIP-relative operands against the checked ELF, including helper calls.
for pc, slot, target in [
    (0x2e14d98, 0x64e1018, 0x1570f30),
    (0x2e14da3, 0x64e1268, 0x1567990),
    (0x2e14db4, 0x64e1268, 0x1567990),
    (0x2e14dd4, 0x64e1018, 0x1570f30),
    (0x1570f49, 0x64e0f70, 0x15ed960),
    (0x1570fa4, 0x64e0f78, 0x162a9a0),
    (0x157100f, 0x64e0aa0, 0x16290d0),
]:
    pos = pc - elf["va"] + elf["offset"]
    assert data[pos:pos+2] == b"\xff\x15"
    assert pc + 6 + struct.unpack_from("<i", data, pos + 2)[0] == slot
    row = next(r for r in elf["relocs"].splitlines() if r.startswith(f"{slot:016x} "))
    assert row.split()[2:] == ["R_X86_64_RELATIVE", f"{target:x}"]
    print(hex(pc), row)

ro = re.search(r"\.rodata +PROGBITS +(\w+) +(\w+)", elf["headers"])
assert int(ro[1], 16) == int(ro[2], 16)
for pc, addr, nanos in [(0x2e14d90, 0x459038, 50_000_000), (0x2e14dcc, 0x459af0, 1_000_000)]:
    pos = pc - elf["va"] + elf["offset"]
    assert pc + 8 + struct.unpack_from("<i", data, pos + 4)[0] == addr
    seconds = struct.unpack_from("<d", data, addr)[0]
    scaled = Fraction(seconds) * 10**9
    assert round(scaled) == nanos
    print(hex(addr), data[addr:addr+8].hex(), seconds, scaled, "rounded ns", nanos)
for addr in (0x616c04, 0x4679d0):
    print(hex(addr), data[addr:addr+12].hex(), struct.unpack_from("<iII", data, addr))

edges = {
    0x2e14363: ("lea", "r14, [r13 + 0xb9c]"),
    0x2e14513: ("mov", "qword ptr [rsp + 0x40], r14"),
    0x2e14c15: ("mov", "r15, qword ptr [rsp + 0x40]"),
    0x2e14d54: ("je", "0x2e15240"),
    0x2e14dba: ("cmp", "r15, rax"),
    0x2e14dbd: ("ja", "0x2e14dda"),
    0x2e14dc4: ("lea", "rsi, [rsp + 0x224]"),
    0x2e14f10: ("mov", "qword ptr [rsp + 0x578], rax"),
    0x2e14f1f: ("mov", "dword ptr [rsp + 0x580], eax"),
    0x1567a24: ("imul", "rcx, rdx, 0x3e8"),
    0x1567a33: ("cmovg", "rax, rcx"),
}
bits = {0x2e14d54: 1, 0x2e14dbd: 0, 0x1567a33: 2}
elf["record"](
    [(0x2e13ea0, 0x2e153c9), (0x1567990, 0x1567a38), (0x1570f30, 0x157104e),
     (0x15ed960, 0x15edb81), (0x162a9a0, 0x162ab02), (0x16290d0, 0x16292fc)],
    [(0x2e13eb1, 0x2e13eb4), (0x2e14363, 0x2e1436a), (0x2e14513, 0x2e14518),
     (0x2e14c15, 0x2e14c1a), (0x2e14cec, 0x2e14cf5), (0x2e14d4a, 0x2e14dda),
     (0x2e14f0b, 0x2e14f41), (0x1567990, 0x1567a38), (0x1570f30, 0x157104e),
     (0x15eda39, 0x15edae7)],
    edges, [(pc, bits.get(pc, -1)) for pc in edges],
)
