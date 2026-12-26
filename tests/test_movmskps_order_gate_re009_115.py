#!/usr/bin/env python3
"""MOVMSKPS (0F 50) in the order-gate-checks and re009-atomic-write
x86 interpreters (node #115): sign bits of the four packed singles
into a general register; EFLAGS and the xmm source untouched."""
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import decimal_scaled_u64 as cpu  # noqa: E402
import order_gate_checks_115 as gate  # noqa: E402
import re009_atomic_write_115 as atomic  # noqa: E402

CODE = 0x1000
MODULES = (gate, atomic)


class Image:
    """Minimal fetch surface over a code blob at CODE."""

    def __init__(self, code):
        self.data = code
        self.cache = {}

    def fetch(self, va):
        if va not in self.cache:
            self.cache[va] = cpu.decode(self.data, va - CODE, va)
        return self.cache[va]

    def read_only(self, va):
        return None


def run(mod, code, xmm=None, regs=None):
    m = mod.Machine(Image(code), {}) if mod is gate else mod.Machine(Image(code), {}, {})
    m.pc = CODE
    for r, v in (xmm or {}).items():
        m.xmm[r] = v
    for r, v in (regs or {}).items():
        m.set_reg(r, v)
    m.flags = [True, False, True, False, True]
    m.step()
    return m


def lanes(*vals):
    return struct.pack('<IIII', *vals)


class MovmskpsTest(unittest.TestCase):
    def test_sign_bits(self):
        # 0f 50 ca : movmskps ecx, xmm2
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                src = lanes(0x80000000, 0x00000000, 0xffffffff, 0x7fffffff)
                m = run(mod, bytes.fromhex('0f50ca'), xmm={2: src},
                        regs={cpu.RCX: 0xdeadbeefcafe})
                self.assertEqual(m.get(cpu.RCX, 64), 0b0101)
                self.assertEqual(m.xmm[2], src)
                self.assertEqual(m.pc, CODE + 3)
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_all_and_no_sign_bits(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex('0f50ca'),
                        xmm={2: lanes(0x80000001, 0xbf800000, 0xff800000, 0x80000000)})
                self.assertEqual(m.get(cpu.RCX, 64), 0b1111)
                m = run(mod, bytes.fromhex('0f50ca'),
                        xmm={2: lanes(0, 0x3f800000, 0x7f800000, 0x7fc00000)})
                self.assertEqual(m.get(cpu.RCX, 64), 0)

    def test_rex_w_r_b(self):
        # 4d 0f 50 c2 : movmskps r8, xmm10 (64-bit destination)
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = run(mod, bytes.fromhex('4d0f50c2'),
                        xmm={10: lanes(0, 0x80000000, 0, 0x80000000)},
                        regs={cpu.R8: 0xffffffffffffffff})
                self.assertEqual(m.get(cpu.R8, 64), 0b1010)
                self.assertEqual(m.pc, CODE + 4)

    def test_memory_operand_rejected(self):
        # 0f 50 08 : mod != 3 is #UD for MOVMSKPS
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises((gate.ToolError, cpu.ToolError)):
                    run(mod, bytes.fromhex('0f5008'), regs={cpu.RAX: 0x2000})

    def test_prefixed_forms_rejected(self):
        # 66 0f 50 is MOVMSKPD; f2/f3 forms do not exist
        for hexcode in ('660f50ca', 'f20f50ca', 'f30f50ca', '66f30f50ca'):
            for mod in MODULES:
                with self.subTest(code=hexcode, mod=mod.__name__):
                    with self.assertRaises((gate.ToolError, cpu.ToolError)):
                        run(mod, bytes.fromhex(hexcode), xmm={2: lanes(0, 0, 0, 0)})


if __name__ == '__main__':
    unittest.main()
