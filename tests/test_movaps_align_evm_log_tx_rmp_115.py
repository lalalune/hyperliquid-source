#!/usr/bin/env python3
"""MOVAPS/MOVAPD load alignment (evm log opcodes, evm tx rmp structs).

Intel SDM: 0F 28 is MOVAPS xmm, m128 (66 0F 28 is MOVAPD); a
128-bit memory operand that is not 16-byte aligned raises #GP(0).
Both evaluators already fault on an unaligned MOVAPS store
(0F 29), but their load path shared the MOVUPS (0F 10) handler
with no alignment check, so an unaligned MOVAPS load silently
read the 16 bytes instead of faulting.  MOVUPS itself permits
unaligned operands and must keep working.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_log_opcodes_115 as log  # noqa: E402
import evm_tx_rmp_structs_115 as tx  # noqa: E402

MODULES = (log, tx)
DATA = bytes(range(64))


class _Code:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return (self._code + bytes(16))[:size]


def run(mod, code, rax):
    m = mod.Machine(_Code(code))
    m.add_region(0x2000, len(DATA), DATA)
    m.regs[0] = rax
    m.step(0x1000)
    return m


class MovapsAlignTest(unittest.TestCase):
    def test_movaps_unaligned_load_faults(self):
        # 0f 28 00  movaps xmm0, [rax] ; rax = 0x2001
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.ToolError):
                    run(mod, bytes.fromhex("0f2800"), 0x2001)

    def test_movapd_unaligned_load_faults(self):
        # 66 0f 28 00  movapd xmm0, [rax] ; rax = 0x2008
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.ToolError):
                    run(mod, bytes.fromhex("660f2800"), 0x2008)

    def test_movaps_aligned_load_control(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex("0f2800"), 0x2010)
                self.assertEqual(m.xmm[0], int.from_bytes(DATA[16:32], "little"))

    def test_movups_unaligned_load_control(self):
        # 0f 10 00  movups xmm0, [rax] ; unaligned is legal
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex("0f1000"), 0x2001)
                self.assertEqual(m.xmm[0], int.from_bytes(DATA[1:17], "little"))

    def test_movaps_register_control(self):
        # 0f 28 c1  movaps xmm0, xmm1
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = mod.Machine(_Code(bytes.fromhex("0f28c1")))
                m.xmm[1] = 0x0123456789abcdef0123456789abcdef
                m.step(0x1000)
                self.assertEqual(m.xmm[0], 0x0123456789abcdef0123456789abcdef)


if __name__ == "__main__":
    unittest.main()
