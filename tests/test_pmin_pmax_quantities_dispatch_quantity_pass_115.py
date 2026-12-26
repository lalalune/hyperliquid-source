import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_dispatch115  # noqa: E402
import quantity_pass_x86_115  # noqa: E402

MODULES = (quantities_dispatch115, quantity_pass_x86_115)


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


class PminPmaxTests(unittest.TestCase):
    def test_decode_family_and_reject_mmx_forms(self):
        cases = {"660fdac1": "pminub", "660fdec1": "pmaxub",
                 "660feac1": "pminsw", "660feec1": "pmaxsw",
                 "66440fdac1": "pminub",   # pminub xmm8, xmm1 (REX.R)
                 "66410feec1": "pmaxsw",   # pmaxsw xmm0, xmm9 (REX.B)
                 "660fda01": "pminub"}     # pminub xmm0, [rcx]
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare forms are MMX on mm registers; F2/F3 forms are
            # not these SSE2 instructions either.
            for hex_bytes in ("0fdac1", "0fdec1", "0feac1", "0feec1",
                              "f20fdac1", "f30feec1",
                              "66f20fdac1", "66f30feec1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring packed pcmpgtb/pandn still decode.
            for hex_bytes, op in (("660f64c1", "pcmpgtb"),
                                  ("660fdfc1", "pandn")):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual(row.op, op, module.__name__)

    def test_unsigned_byte_lanes(self):
        for module in MODULES:
            # 0x80 vs 0x7F is unsigned here: min is 0x7F, max 0x80.
            _, m = run(module, "660fdac1",
                       {0: lanes(1, [0xFF, 0x10, 0x80] + [0] * 13),
                        1: lanes(1, [1, 0x20, 0x7F] + [0] * 13)})
            self.assertEqual(m.xmm[0],
                             lanes(1, [1, 0x10, 0x7F] + [0] * 13),
                             module.__name__)
            _, m = run(module, "660fdec1",
                       {0: lanes(1, [0xFF, 0x10, 0x80] + [0] * 13),
                        1: lanes(1, [1, 0x20, 0x7F] + [0] * 13)})
            self.assertEqual(m.xmm[0],
                             lanes(1, [0xFF, 0x20, 0x80] + [0] * 13),
                             module.__name__)

    def test_signed_word_lanes(self):
        for module in MODULES:
            # -1 (0xFFFF) is below 1 and -32768 (0x8000) below
            # 32767 (0x7FFF) as signed words.
            _, m = run(module, "660feac1",
                       {0: lanes(2, [0xFFFF, 0x8000, 5] + [0] * 5),
                        1: lanes(2, [1, 0x7FFF, 9] + [0] * 5)})
            self.assertEqual(m.xmm[0],
                             lanes(2, [0xFFFF, 0x8000, 5] + [0] * 5),
                             module.__name__)
            # REX.B form reads the source from xmm9.
            _, m = run(module, "66410feec1",
                       {0: lanes(2, [0xFFFF, 0x8000, 5] + [0] * 5),
                        9: lanes(2, [1, 0x7FFF, 9] + [0] * 5)})
            self.assertEqual(m.xmm[0],
                             lanes(2, [1, 0x7FFF, 9] + [0] * 5),
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
