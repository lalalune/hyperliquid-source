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
DST = (0xFFFF, 1, 1, 0xFFFF, 1, 0, 0x1111, 0x5555)
SRC = (1, 2, 0xFFFF, 0x8000, 0x7FFF, 0, 0x1234, 0xAAAA)
# Native (gcc intrinsics) results for the lanes above.
ADD = (0x0000, 3, 0x0000, 0x7FFF, 0x8000, 0, 0x2345, 0xFFFF)
SUB = (0xFFFE, 0xFFFF, 2, 0x7FFF, 0x8002, 0, 0xFEDD, 0xAAAB)


def machine(module, modrm=0xC8):
    """Machine over an image whose first byte is the given ModRM."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    m.set_reg(0, 0x2000)
    m.flags = [True, False, True, False, True]
    m.xmm[0] = struct.pack("<8H", *SRC)
    m.xmm[1] = struct.pack("<8H", *DST)
    for i, b in enumerate(struct.pack("<8H", *SRC)):
        m.mem[0x2000 + i] = b
    return m


def run(m, key, rep=0, wide16=True, rex=0, rexr=0):
    insn = types.SimpleNamespace(modrm=0, rex=rex, rep=rep, wide16=wide16,
                                 va=0x1000, size=4, off=0)
    m.two_byte(insn, key, 64 if rex & 8 else 16 if wide16 else 32, rexr, 0x1000)


def lanes(m, reg=1):
    return struct.unpack("<8H", m.xmm[reg])


class PaddwPsubwTests(unittest.TestCase):
    """PADDW/PSUBW (66 0F FD/F9), eight wrapping 16-bit lanes.

    Both tools model the neighbouring ANDPS (0F 54), but these
    packed-word forms fell through and were refused as not
    modelled.  Encodings verified with gcc/objdump and lane
    results natively; no flags are touched.
    """

    def test_register_forms_wrap_per_lane(self):
        for module in MODULES:
            for key, want in (((0x0F, 0xFD), ADD), ((0x0F, 0xF9), SUB)):
                with self.subTest(module=module.__name__, key=key):
                    m = machine(module)  # paddw/psubw xmm1, xmm0
                    run(m, key)
                    self.assertEqual(lanes(m), want)
                    self.assertEqual(m.flags, [True, False, True, False, True])
                    self.assertEqual(lanes(m, 0), SRC)

    def test_memory_forms(self):
        for module in MODULES:
            for key, want in (((0x0F, 0xFD), ADD), ((0x0F, 0xF9), SUB)):
                with self.subTest(module=module.__name__, key=key):
                    m = machine(module, 0x08)  # paddw/psubw xmm1, (%rax)
                    run(m, key)
                    self.assertEqual(lanes(m), want)

    def test_rex_w_ignored_and_rex_r_extends(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                run(m, (0x0F, 0xFD), rex=0x48)  # REX.W paddw xmm1, xmm0
                self.assertEqual(lanes(m), ADD)
                m = machine(module)
                m.xmm[9] = struct.pack("<8H", *DST)
                run(m, (0x0F, 0xF9), rex=0x44, rexr=8)  # psubw xmm9, xmm0
                self.assertEqual(lanes(m, 9), SUB)
                self.assertEqual(lanes(m), DST)

    def test_unknown_operand_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = None
                run(m, (0x0F, 0xFD))
                self.assertIsNone(m.xmm[1])
                m = machine(module, 0x08)
                m.mem.clear()
                m.image.read_only = lambda at: None
                run(m, (0x0F, 0xF9))
                self.assertIsNone(m.xmm[1])

    def test_misaligned_memory_rejected(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, 0x08)
                m.set_reg(0, 0x2008)
                with self.assertRaises(module.cpu.ToolError):
                    run(m, (0x0F, 0xFD))

    def test_rep_prefix_and_mmx_form_rejected(self):
        # F2/F3 are #UD for paddw/psubw; without 66h these are the
        # MMX forms, which stay unmodelled (no mm state here).
        for module in MODULES:
            for kwargs in ({"rep": 0xF2}, {"rep": 0xF3}, {"wide16": False}):
                with self.subTest(module=module.__name__, kwargs=kwargs):
                    m = machine(module)
                    with self.assertRaises(module.cpu.ToolError):
                        run(m, (0x0F, 0xFD), **kwargs)

    def test_andps_sibling_regression(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                run(m, (0x0F, 0x54), wide16=False)  # andps xmm1, xmm0
                want = tuple(a & b for a, b in zip(DST, SRC))
                # andps is bitwise over 128 bits, same per word lane.
                self.assertEqual(lanes(m), want)


if __name__ == "__main__":
    unittest.main()
