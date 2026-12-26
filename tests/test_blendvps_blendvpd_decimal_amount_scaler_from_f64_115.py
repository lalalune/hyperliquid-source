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


def machine(module, modrm=0xC1):
    """Machine over an image whose first byte is the given ModRM."""
    m = module.Machine.__new__(module.Machine)
    data = bytearray(64)
    data[0] = modrm
    module.cpu.Machine.__init__(m, types.SimpleNamespace(data=bytes(data)))
    return m


def run(m, opcode=0x14, rep=0, wide16=True):
    insn = types.SimpleNamespace(modrm=0, rex=0, rep=rep, wide16=wide16,
                                 va=0x1000, size=5, off=0)
    m.two_byte(insn, (0x0F, 0x38, opcode), 32, 0, 0x1000)


class BlendvTests(unittest.TestCase):
    """BLENDVPS/BLENDVPD (66 0F 38 14/15) in both decimal evaluators.

    Both tools model the neighbouring packed-SSE forms ANDPS/ORPS
    (0F 54/56) in their two_byte() overrides, but both blend forms
    fell through to the shared evaluator, which refuses them as not
    modelled.  Each destination lane is replaced by the source lane
    when the sign bit of the matching xmm0 mask lane is set.
    """

    def test_blendvps_register_mask_in_xmm0(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # blendvps xmm2, xmm3 with the mask in xmm0
                m = machine(module, modrm=0xD3)
                m.xmm[0] = struct.pack("<4I", 0x80000000, 0, 0xFFFFFFFF, 0x7FFFFFFF)
                m.xmm[2] = struct.pack("<4I", 1, 2, 3, 4)
                m.xmm[3] = struct.pack("<4I", 5, 6, 7, 8)
                run(m)
                self.assertEqual(struct.unpack("<4I", m.xmm[2]), (5, 2, 7, 4))

    def test_blendvpd_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xD3)  # blendvpd xmm2, xmm3
                m.xmm[0] = struct.pack("<2Q", 0x8000000000000000, 0)
                m.xmm[2] = struct.pack("<2Q", 11, 22)
                m.xmm[3] = struct.pack("<2Q", 33, 44)
                run(m, opcode=0x15)
                self.assertEqual(struct.unpack("<2Q", m.xmm[2]), (33, 22))

    def test_blendvps_destination_is_mask(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)  # blendvps xmm0, xmm1
                m.xmm[0] = struct.pack("<4I", 0x80000000, 2, 0x80000000, 4)
                m.xmm[1] = struct.pack("<4I", 5, 6, 7, 8)
                run(m)
                self.assertEqual(struct.unpack("<4I", m.xmm[0]),
                                 (5, 2, 7, 4))

    def test_blendvpd_memory(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x10)  # blendvpd xmm2, [rax]
                m.put(module.cpu.RAX, 64, 0x20000)
                m.store(0x20000, 8, 33)
                m.store(0x20008, 8, 44)
                m.xmm[0] = struct.pack("<2Q", 0, 0x8000000000000000)
                m.xmm[2] = struct.pack("<2Q", 11, 22)
                run(m, opcode=0x15)
                self.assertEqual(struct.unpack("<2Q", m.xmm[2]), (11, 44))

    def test_blendvps_misaligned_memory_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x10)  # blendvps xmm2, [rax]
                m.put(module.cpu.RAX, 64, 0x20008)
                m.xmm[0] = m.xmm[2] = bytes(16)
                with self.assertRaises(module.cpu.ToolError):
                    run(m)

    def test_unknown_mask_or_source_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xD3)
                m.xmm[0] = None
                m.xmm[2] = m.xmm[3] = bytes(16)
                run(m)
                self.assertIsNone(m.xmm[2])
                m = machine(module, modrm=0xD3)
                m.xmm[0] = m.xmm[2] = bytes(16)
                m.xmm[3] = None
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
