#!/usr/bin/env python3
"""False CMOVcc in the oi-cap-predicate / oi-price-gate tools (#115).

CMOVcc occurs in the named bodies of both tools (oi_cap_predicate_115
predicate 0x44883f0: 49 0f 43 c5 cmovae r8,rbp at 0x448855f;
oi_price_gate_115 host 0x447ab80: 48 0f 47 c8 cmova rcx,rax at
0x447ac79). When the condition is false the destination is not modified
at all: a 32-bit CMOVcc must not zero-extend (clear the upper half of)
the destination register, and a memory source must not be read.
Both interpreters read the source and rewrote the destination low half
unconditionally, so a false cmov r32 cleared bits 63:32 and a false
cmov with an unmapped memory source faulted.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import oi_cap_predicate_115 as cap  # noqa: E402
import oi_price_gate_115 as price  # noqa: E402

MODULES = (cap, price)
DEST = 0xAABBCCDD11223344
SRC = 0x99AABBCC55667788


def run(module, code, zf, rax=DEST, rcx=SRC):
    machine = module.Machine(None)
    machine.regs[module.RAX] = rax
    machine.regs[module.RCX] = rcx
    machine.zf = zf
    row = module.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class Cmov32NotTakenUpper(unittest.TestCase):
    def test_false_cmov32_preserves_full_destination_both(self):
        for module in MODULES:
            # 0f 44 c1  cmove eax, ecx ; ZF=0
            m = run(module, bytes.fromhex("0f44c1"), zf=False)
            self.assertEqual(m.regs[module.RAX], DEST, module.__name__)

    def test_true_cmov32_zero_extends_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("0f44c1"), zf=True)
            self.assertEqual(m.regs[module.RAX], SRC & 0xFFFFFFFF,
                             module.__name__)

    def test_false_cmov_memory_source_not_read_both(self):
        for module in MODULES:
            # 0f 44 08  cmove ecx, dword [rax] ; ZF=0, rax unmapped
            m = run(module, bytes.fromhex("0f4408"), zf=False,
                    rax=0x12345000, rcx=DEST)
            self.assertEqual(m.regs[module.RCX], DEST, module.__name__)
            # 48 0f 44 08  cmove rcx, qword [rax] ; ZF=0, rax unmapped
            m = run(module, bytes.fromhex("480f4408"), zf=False,
                    rax=0x12345000, rcx=DEST)
            self.assertEqual(m.regs[module.RCX], DEST, module.__name__)

    def test_true_cmov64_and_false_cmov16_both(self):
        for module in MODULES:
            m = run(module, bytes.fromhex("480f44c1"), zf=True)
            self.assertEqual(m.regs[module.RAX], SRC, module.__name__)
            # 66 0f 44 c1  cmove ax, cx ; ZF=0 preserves everything
            m = run(module, bytes.fromhex("660f44c1"), zf=False)
            self.assertEqual(m.regs[module.RAX], DEST, module.__name__)
            m = run(module, bytes.fromhex("660f44c1"), zf=True)
            self.assertEqual(m.regs[module.RAX],
                             (DEST & ~0xFFFF) | (SRC & 0xFFFF),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
