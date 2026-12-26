import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_band_gates_115  # noqa: E402
import qty_map_entry_115  # noqa: E402

MODULES = (order_band_gates_115, qty_map_entry_115)
POISON = 0x112233445566778899AABBCCDDEEFF00


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def run(module, hex_bytes, regs=None, xmm=None):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [POISON] * 16
    machine.memory = None
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class CvtScalarIntFloatTests(unittest.TestCase):
    def test_decode_family(self):
        cases = {
            "f30f2ac1": ("cvtsi2ss", 4),    # cvtsi2ss xmm0, ecx
            "f3480f2ac1": ("cvtsi2ss", 8),  # cvtsi2ss xmm0, rcx
            "f30f2cc1": ("cvttss2si", 4),   # cvttss2si eax, xmm1
            "f30f2dc1": ("cvtss2si", 4),    # cvtss2si eax, xmm1
            "f20f2dc1": ("cvtsd2si", 4),    # cvtsd2si eax, xmm1
            "f2480f2dc1": ("cvtsd2si", 8),  # cvtsd2si rax, xmm1
            "66f30f2cc1": ("cvttss2si", 4),  # 66 is ignored here
            "f20f2cc1": ("cvttsd2si", 4),   # pre-existing form
            "f20f2ac1": ("cvtsi2sd", 4),    # pre-existing form
        }
        for module in MODULES:
            for hex_bytes, (op, width) in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, width),
                                 (module.__name__, hex_bytes))

    def test_single_conversions(self):
        for module in MODULES:
            # cvtsi2ss xmm0, ecx with ecx=-3: low dword only.
            _, m = run(module, "f30f2ac1", regs={1: 0xFFFFFFFD})
            self.assertEqual(m.xmm[0], (POISON & ~0xFFFFFFFF) | f32(-3.0),
                             module.__name__)
            # cvttss2si truncates; cvtss2si rounds ties to even.
            _, m = run(module, "f30f2cc1", xmm={1: f32(-2.9)})
            self.assertEqual(m.regs[0], (-2) & 0xFFFFFFFF, module.__name__)
            for value, want in ((2.5, 2), (3.5, 4), (-2.5, -2)):
                _, m = run(module, "f30f2dc1", xmm={1: f32(value)})
                self.assertEqual(m.regs[0], want & 0xFFFFFFFF,
                                 (module.__name__, value))
            # NaN and overflow give the indefinite integer.
            for bits in (0x7FC00001, f32(3.0e9), f32(float("inf"))):
                _, m = run(module, "f30f2dc1", xmm={1: bits})
                self.assertEqual(m.regs[0], 0x80000000, module.__name__)
            # REX.W widens the integer side.
            _, m = run(module, "f3480f2dc1", xmm={1: f32(-2.5)})
            self.assertEqual(m.regs[0], (-2) & 0xFFFFFFFFFFFFFFFF,
                             module.__name__)

    def test_double_rounding_form(self):
        for module in MODULES:
            _, m = run(module, "f20f2dc1", xmm={1: f64(3.5)})
            self.assertEqual(m.regs[0], 4, module.__name__)
            _, m = run(module, "f20f2dc1", xmm={1: 0x7FF8000000000001})
            self.assertEqual(m.regs[0], 0x80000000, module.__name__)
            # The truncating double form is unchanged.
            _, m = run(module, "f20f2cc1", xmm={1: f64(-2.9)})
            self.assertEqual(m.regs[0], (-2) & 0xFFFFFFFF, module.__name__)


if __name__ == "__main__":
    unittest.main()
