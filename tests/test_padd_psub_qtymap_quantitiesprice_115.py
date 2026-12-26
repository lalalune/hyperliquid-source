import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import qty_map_entry_115  # noqa: E402
import quantities_price_map_115  # noqa: E402

MODULES = (qty_map_entry_115, quantities_price_map_115)


def lanes(size, values):
    return sum(v << (8 * size * i) for i, v in enumerate(values))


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


class PaddPsubTests(unittest.TestCase):
    def test_decode_family_and_reject_mmx_forms(self):
        cases = {"660ffcc1": "paddb", "660ffdc1": "paddw",
                 "660ffec1": "paddd", "660fd4c1": "paddq",
                 "660ff8c1": "psubb", "660ff9c1": "psubw",
                 "660ffac1": "psubd",
                 "66440ffcc1": "paddb",   # paddb xmm8, xmm1 (REX.R)
                 "66410ffac1": "psubd"}   # psubd xmm0, xmm9 (REX.B)
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare forms are MMX on mm registers; F2/F3 forms are
            # not these SSE2 instructions either.
            for hex_bytes in ("0ffcc1", "0fd4c1", "0ff8c1", "0ffbc1",
                              "f20ffcc1", "f30ffcc1",
                              "f20ffbc1", "f30ffbc1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring packed andpd still decodes.
            data = bytes.fromhex("660fdbc1") + b"\x00" * 8
            row = module.decode(lambda va, count: data[:count], 0)
            self.assertEqual(row.op, "andpd", module.__name__)

    def test_add_lanes_wrap_without_carry(self):
        for module in MODULES:
            # paddb: 0xFF + 1 wraps to 0 in its own byte lane only.
            _, m = run(module, "660ffcc1",
                       {0: lanes(1, [0xFF, 0x10] + [0] * 14),
                        1: lanes(1, [1, 0x20] + [0] * 14)})
            self.assertEqual(m.xmm[0], lanes(1, [0, 0x30] + [0] * 14),
                             module.__name__)
            # paddw / paddd / paddq wrap at 16/32/64 bits.
            _, m = run(module, "660ffdc1",
                       {0: lanes(2, [0xFFFF, 5] + [0] * 6),
                        1: lanes(2, [2, 7] + [0] * 6)})
            self.assertEqual(m.xmm[0], lanes(2, [1, 12] + [0] * 6),
                             module.__name__)
            _, m = run(module, "660ffec1",
                       {0: lanes(4, [0xFFFFFFFF, 5, 0, 0]),
                        1: lanes(4, [1, 7, 0, 0])})
            self.assertEqual(m.xmm[0], lanes(4, [0, 12, 0, 0]),
                             module.__name__)
            _, m = run(module, "660fd4c1",
                       {0: lanes(8, [(1 << 64) - 1, 5]),
                        1: lanes(8, [1, 7])})
            self.assertEqual(m.xmm[0], lanes(8, [0, 12]),
                             module.__name__)

    def test_sub_lanes_wrap_without_borrow(self):
        for module in MODULES:
            # psubb: 0 - 1 wraps to 0xFF in its own byte lane only.
            _, m = run(module, "660ff8c1",
                       {0: lanes(1, [0, 0x30] + [0] * 14),
                        1: lanes(1, [1, 0x10] + [0] * 14)})
            self.assertEqual(m.xmm[0], lanes(1, [0xFF, 0x20] + [0] * 14),
                             module.__name__)
            _, m = run(module, "660ff9c1",
                       {0: lanes(2, [0, 12] + [0] * 6),
                        1: lanes(2, [1, 7] + [0] * 6)})
            self.assertEqual(m.xmm[0], lanes(2, [0xFFFF, 5] + [0] * 6),
                             module.__name__)
            _, m = run(module, "660ffac1",
                       {0: lanes(4, [0, 12, 0, 0]),
                        1: lanes(4, [1, 7, 0, 0])})
            self.assertEqual(m.xmm[0], lanes(4, [0xFFFFFFFF, 5, 0, 0]),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
