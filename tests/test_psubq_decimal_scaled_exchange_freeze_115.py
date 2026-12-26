import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as cpu  # noqa: E402
import exchange_freeze_115 as exch  # noqa: E402

MODULES = (cpu, exch)
DST = struct.pack("<QQ", 5, 0x1_0000_0000)
SRC = struct.pack("<QQ", 7, 1)
WANT = struct.pack("<QQ", (5 - 7) % (1 << 64), 0xFFFF_FFFF)


def machine(module, modrm=0xC1):
    """Machine with one ModRM byte at data[0] (default mod=3, reg=0, rm=1)."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(m, two=0xFB, wide16=True, rep=0, rex=0, rexr=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=4, off=0)
    m.two_byte(insn, (0x0F, two), 32, rexr, 0x1000)


class PsubqTests(unittest.TestCase):
    """PSUBQ (66 0F FB) in the decimal-scaled and exchange-freeze evaluators.

    Both tools model the neighbouring packed SSE move MOVAPS
    (0F 28), and exchange-freeze already decodes PMULUDQ
    (66 0F F4), but PSUBQ fell through to the shared refusal as
    not modelled.  Each qword lane subtracts the source lane from
    the destination lane modulo 2**64; flags are untouched.
    """

    def test_psubq_register_wraps(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                m.flags = [True, False, True, False, True]
                run(m)
                self.assertEqual(m.xmm[0], WANT)
                self.assertEqual(m.xmm[1], SRC)
                self.assertEqual(m.flags, [True, False, True, False, True])

    def test_psubq_memory_source(self):
        m = machine(cpu, modrm=0x00)  # mod=0, reg=0, rm=0 -> [rax]
        m.set_reg(cpu.RAX, 0x2000)
        lo, hi = struct.unpack("<QQ", SRC)
        m.store(0x2000, 8, lo)
        m.store(0x2008, 8, hi)
        m.xmm[0] = DST
        run(m)
        self.assertEqual(m.xmm[0], WANT)

    def test_rex_r_destination_and_rex_b_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[8], m.xmm[9] = DST, SRC
                run(m, rex=0x45, rexr=8)
                self.assertEqual(m.xmm[8], WANT)
                self.assertIsNone(m.xmm[0])

    def test_self_psubq_zeroes(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xC0)
                m.xmm[0] = DST
                run(m)
                self.assertEqual(m.xmm[0], bytes(16))

    def test_unknown_operand_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = DST
                run(m)
                self.assertIsNone(m.xmm[0])
                m = machine(module)
                m.xmm[1] = SRC
                run(m)
                self.assertIsNone(m.xmm[0])

    def test_unaligned_memory_source_faults(self):
        m = machine(cpu, modrm=0x00)
        m.set_reg(cpu.RAX, 0x2008)
        m.xmm[0] = DST
        with self.assertRaises(cpu.ToolError):
            run(m)
        self.assertEqual(m.xmm[0], DST)

    def test_bare_mmx_and_rep_prefix_refused(self):
        # Plain 0F FB is the 64-bit MMX form; F2/F3 66 0F FB is #UD.
        for module in MODULES:
            for wide16, rep in ((False, 0), (True, 0xF2), (True, 0xF3)):
                with self.subTest(module=module.__name__, wide16=wide16, rep=rep):
                    m = machine(module)
                    m.xmm[0], m.xmm[1] = DST, SRC
                    with self.assertRaises(cpu.ToolError):
                        run(m, wide16=wide16, rep=rep)
                    self.assertEqual(m.xmm[0], DST)

    def test_movaps_sibling_still_works(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0], m.xmm[1] = DST, SRC
                run(m, two=0x28)
                self.assertEqual(m.xmm[0], SRC)


if __name__ == "__main__":
    unittest.main()
