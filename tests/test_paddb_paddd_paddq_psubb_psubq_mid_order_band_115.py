import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_band_gates_115)

LEFT = 0x7F80FF0102030405060708090A0B0C0D
RIGHT = 0x0102030405060708090A0B0C0D0E0F10


def pack(lanes, size):
    return sum(lane << (8 * size * i) for i, lane in enumerate(lanes))


def run(module, hex_bytes, xmm):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    row = module.decode(lambda va, count: data[:count], 0)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    for reg, value in xmm.items():
        machine.xmm[reg] = value
    machine.step(row)
    return row, machine


class PaddPsubTests(unittest.TestCase):
    def test_decode_family_and_reject_mmx_forms(self):
        cases = {"660ffcc1": "paddb", "660ffec1": "paddd",
                 "660fd4c1": "paddq", "660ff8c1": "psubb",
                 "660ffbc1": "psubq",
                 "66440ffcc1": "paddb",   # paddb xmm8, xmm1 (REX.R)
                 "66410ffbc1": "psubq",   # psubq xmm0, xmm9 (REX.B)
                 "660fd401": "paddq"}     # paddq xmm0, [rcx]
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare forms are MMX on mm registers; F2/F3 forms are
            # not these SSE2 instructions either.
            for hex_bytes in ("0ffcc1", "0ffec1", "0fd4c1",
                              "0ff8c1", "0ffbc1",
                              "f20ffcc1", "f30ffbc1",
                              "66f20fd4c1", "66f30ff8c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring SSE2 ops still decode.
            for hex_bytes, op in (("660f75c1", "pcmpeqw"),
                                  ("660f65c1", "pcmpgtw"),
                                  ("660f63c1", "packsswb")):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual(row.op, op, module.__name__)

    def test_packed_add_subtract_step(self):
        # Expected lanes verified on x86-64 hardware for these
        # exact inputs; carries/borrows never cross a lane
        # boundary (byte 0xFF+0x05 wraps to 0x02 in-lane, the
        # dword 0x7F80FF01+0x01020304 keeps its own carry).
        expected = {
            "660ffcc1": pack([0x1D, 0x1B, 0x19, 0x17, 0x15, 0x13,
                              0x11, 0x0F, 0x0D, 0x0B, 0x09, 0x07,
                              0x05, 0x02, 0x82, 0x80], 1),
            "660ffec1": pack([0x17191B1D, 0x0F111315,
                              0x07090B0D, 0x80830205], 4),
            "660fd4c1": pack([0x0F11131517191B1D,
                              0x8083020507090B0D], 8),
            "660ff8c1": pack([0xFD] * 13 + [0xFC, 0x7E, 0x7E], 1),
            "660ffbc1": pack([0xFCFCFCFCFCFCFCFD,
                              0x7E7EFBFCFCFCFCFD], 8),
        }
        for module in MODULES:
            for hex_bytes, want in expected.items():
                _, m = run(module, hex_bytes, {0: LEFT, 1: RIGHT})
                self.assertEqual(m.xmm[0], want,
                                 (module.__name__, hex_bytes))
                self.assertTrue(m.cf and m.zf and m.sf and m.of
                                and m.pf, module.__name__)
            # REX.B form reads the source from xmm9.
            _, m = run(module, "66410ffbc1", {0: LEFT, 9: RIGHT})
            self.assertEqual(m.xmm[0], expected["660ffbc1"],
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
