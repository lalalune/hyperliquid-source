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


def run(m, wide16=False, rep=0, opcode=0x15):
    insn = types.SimpleNamespace(modrm=0, rex=0, rep=rep, wide16=wide16,
                                 va=0x1000, size=3, off=0)
    m.two_byte(insn, (0x0F, opcode), 32, 0, 0x1000)


class UnpckhTests(unittest.TestCase):
    """UNPCKHPS/UNPCKHPD (0F 15) in both decimal evaluators.

    Both tools model the neighbouring two-byte forms ANDPS/ORPS
    (0F 54/56) in their two_byte() overrides, but both 0F 15 forms
    fell through to the shared evaluator, which refuses them as not
    modelled.  UNPCKHPS interleaves the high two 32-bit lanes of
    destination and source, destination first; UNPCKHPD does the
    same with the high 64-bit lanes.
    """

    def test_unpckhps_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<4I", 1, 2, 3, 4)
                m.xmm[1] = struct.pack("<4I", 5, 6, 7, 8)
                run(m)  # unpckhps xmm0, xmm1
                self.assertEqual(struct.unpack("<4I", m.xmm[0]), (3, 7, 4, 8))

    def test_unpckhpd_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = struct.pack("<2Q", 11, 22)
                m.xmm[1] = struct.pack("<2Q", 33, 44)
                run(m, wide16=True)  # unpckhpd xmm0, xmm1
                self.assertEqual(struct.unpack("<2Q", m.xmm[0]), (22, 44))

    def test_unpckhps_self_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0xC0)  # xmm0, xmm0
                m.xmm[0] = struct.pack("<4I", 1, 2, 3, 4)
                run(m)
                self.assertEqual(struct.unpack("<4I", m.xmm[0]), (3, 3, 4, 4))

    def test_unpckhpd_memory(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)  # xmm0, [rax]
                m.put(module.cpu.RAX, 64, 0x20000)
                m.store(0x20000, 8, 33)
                m.store(0x20008, 8, 44)
                m.xmm[0] = struct.pack("<2Q", 11, 22)
                run(m, wide16=True)
                self.assertEqual(struct.unpack("<2Q", m.xmm[0]), (22, 44))

    def test_unpckhps_misaligned_memory_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module, modrm=0x00)  # xmm0, [rax]
                m.put(module.cpu.RAX, 64, 0x20008)
                m.xmm[0] = bytes(16)
                with self.assertRaises(module.cpu.ToolError):
                    run(m)

    def test_unknown_source_makes_destination_unknown(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = bytes(16)
                m.xmm[1] = None
                run(m)
                self.assertIsNone(m.xmm[0])

    def test_rep_prefix_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for rep in (0xF2, 0xF3):
                    m = machine(module)
                    m.xmm[0] = m.xmm[1] = bytes(16)
                    with self.assertRaises(module.cpu.ToolError):
                        run(m, rep=rep)

    def test_andps_regression(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = machine(module)
                m.xmm[0] = bytes([0xF0] * 16)
                m.xmm[1] = bytes([0x3C] * 16)
                run(m, opcode=0x54)  # andps xmm0, xmm1
                self.assertEqual(m.xmm[0], bytes([0x30] * 16))


if __name__ == "__main__":
    unittest.main()
