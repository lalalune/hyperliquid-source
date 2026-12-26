import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_band_gates_115)
MASK128 = (1 << 128) - 1


def run(module, hex_bytes, xmm):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = None
    for reg, value in xmm.items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class PandPandnPorTests(unittest.TestCase):
    def test_decode_family_and_reject_mmx_forms(self):
        cases = {"660fdbc1": "pand", "660fdfc1": "pandn",
                 "660febc1": "por",
                 "66440fdbc1": "pand",    # pand xmm8, xmm1 (REX.R)
                 "66410febc1": "por",     # por xmm0, xmm9 (REX.B)
                 "660fdb01": "pand"}      # pand xmm0, [rcx]
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare forms are MMX on mm registers; F2/F3 forms are
            # not these SSE2 instructions either.
            for hex_bytes in ("0fdbc1", "0fdfc1", "0febc1",
                              "f20fdbc1", "f30febc1",
                              "66f20fdbc1", "66f30febc1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring logical ops still decode: pxor
            # (66 0F EF, as xorps), andps and andpd.
            for hex_bytes, op in (("660fefc1", "xorps"),
                                  ("0f54c1", "andps"),
                                  ("660f54c1", "andpd")):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual(row.op, op, module.__name__)

    def test_bitwise_step(self):
        left = 0xFF00FF00FF00FF00FF00FF00FF00FF00
        right = 0x0FF00FF00FF00FF00FF00FF00FF00FF0
        for module in MODULES:
            _, m = run(module, "660fdbc1", {0: left, 1: right})
            self.assertEqual(m.xmm[0], left & right, module.__name__)
            # pandn complements the destination, not the source:
            # (~left) & right, which differs from left & ~right.
            _, m = run(module, "660fdfc1", {0: left, 1: right})
            self.assertEqual(m.xmm[0], (~left & MASK128) & right,
                             module.__name__)
            self.assertNotEqual(m.xmm[0], left & (~right & MASK128),
                                module.__name__)
            _, m = run(module, "660febc1", {0: left, 1: right})
            self.assertEqual(m.xmm[0], left | right, module.__name__)
            # REX.B form reads the source from xmm9.
            _, m = run(module, "66410febc1", {0: left, 9: right})
            self.assertEqual(m.xmm[0], left | right, module.__name__)


if __name__ == "__main__":
    unittest.main()
