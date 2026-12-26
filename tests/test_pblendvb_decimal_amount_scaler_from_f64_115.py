import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_amount_scaler_115 as scaler  # noqa: E402
import decimal_from_f64_115 as from_f64  # noqa: E402

MODULES = (scaler, from_f64)
MASK = bytes([0x80, 0x00, 0xFF, 0x7F] * 4)
DST = bytes(range(16))
SRC = bytes(range(100, 116))
WANT = bytes(s if k & 0x80 else d for s, d, k in zip(SRC, DST, MASK))


def machine(module, modrm=0xC1):
    """Machine over an image whose first byte is the given ModRM."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(m, rep=0, wide16=True):
    insn = types.SimpleNamespace(modrm=0, rex=0, rep=rep, wide16=wide16,
                                 va=0x1000, size=5, off=0)
    m.two_byte(insn, (0x0F, 0x38, 0x10), 32, 0, 0x1000)


class PblendvbTests(unittest.TestCase):
    """PBLENDVB (66 0F 38 10) in both decimal evaluators.

    Both tools model the neighbouring packed-SSE forms ANDPS/ORPS
    (0F 54/56) in their two_byte() overrides, but PBLENDVB fell
    through to the shared evaluator, which refuses it as not
    modelled.  Each destination byte is replaced by the source byte
    when the sign bit of the matching xmm0 mask byte is set.
    """

    def test_register_mask_in_xmm0(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # pblendvb xmm2, xmm3 with the mask in xmm0
                m = machine(module, modrm=0xD3)
                m.xmm[0] = MASK
                m.xmm[2] = DST
                m.xmm[3] = SRC
                run(m)
                self.assertEqual(m.xmm[2], WANT)

    def test_destination_is_mask(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)  # pblendvb xmm0, xmm1
                m.xmm[0] = MASK
                m.xmm[1] = SRC
                run(m)
                self.assertEqual(m.xmm[0],
                                 bytes(s if k & 0x80 else k
                                       for s, k in zip(SRC, MASK)))

    def test_memory(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x10)  # pblendvb xmm2, [rax]
                m.put(module.cpu.RAX, 64, 0x20000)
                lo, hi = struct.unpack("<QQ", SRC)
                m.store(0x20000, 8, lo)
                m.store(0x20008, 8, hi)
                m.xmm[0] = MASK
                m.xmm[2] = DST
                run(m)
                self.assertEqual(m.xmm[2], WANT)

    def test_misaligned_memory_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x10)  # pblendvb xmm2, [rax]
                m.put(module.cpu.RAX, 64, 0x20008)
                m.xmm[0] = m.xmm[2] = bytes(16)
                with self.assertRaises(module.cpu.ToolError):
                    run(m)

    def test_unknown_operand_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for unknown in (0, 2, 3):  # mask, destination, source
                    m = machine(module, modrm=0xD3)
                    m.xmm[0] = MASK
                    m.xmm[2] = DST
                    m.xmm[3] = SRC
                    m.xmm[unknown] = None
                    run(m)
                    self.assertIsNone(m.xmm[2])

    def test_rep_prefix_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for rep in (0xF2, 0xF3):
                    m = machine(module, modrm=0xD3)
                    m.xmm[0] = m.xmm[2] = m.xmm[3] = bytes(16)
                    with self.assertRaises(module.cpu.ToolError):
                        run(m, rep=rep)

    def test_without_66_prefix_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xD3)
                m.xmm[0] = m.xmm[2] = m.xmm[3] = bytes(16)
                with self.assertRaises(module.cpu.ToolError):
                    run(m, wide16=False)

    def test_andps_regression(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = bytes([0xF0] * 16)
                m.xmm[1] = bytes([0x3C] * 16)
                insn = types.SimpleNamespace(modrm=0, rex=0, rep=0,
                                             wide16=False, va=0x1000,
                                             size=3, off=0)
                m.two_byte(insn, (0x0F, 0x54), 32, 0, 0x1000)
                self.assertEqual(m.xmm[0], bytes([0x30] * 16))


if __name__ == "__main__":
    unittest.main()
