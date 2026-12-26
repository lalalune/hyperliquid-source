import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

MODULES = (oi_cap_predicate_115, oi_fold_scale_115)


def pack(lanes):
    return sum(lane << (16 * i) for i, lane in enumerate(lanes))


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


class PmulwTests(unittest.TestCase):
    def test_decode_family_and_reject_mmx_forms(self):
        cases = {"660fd5c1": "pmullw", "660fe4c1": "pmulhuw",
                 "660fe5c1": "pmulhw",
                 "66440fd5c1": "pmullw",   # pmullw xmm8, xmm1 (REX.R)
                 "66410fe5c1": "pmulhw",   # pmulhw xmm0, xmm9 (REX.B)
                 "660fd501": "pmullw"}     # pmullw xmm0, [rcx]
        for module in MODULES:
            for hex_bytes, op in cases.items():
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual((row.op, row.width), (op, 16),
                                 (module.__name__, hex_bytes))
            # Bare forms are MMX on mm registers; F2/F3 forms are
            # not these SSE2 instructions either.
            for hex_bytes in ("0fd5c1", "0fe4c1", "0fe5c1",
                              "f20fd5c1", "f30fe5c1",
                              "66f20fd5c1", "66f30fe4c1"):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    module.decode(lambda va, count: data[:count], 0)
            # Neighbouring SSE2 word ops still decode.
            for hex_bytes, op in (("660f75c1", "pcmpeqw"),
                                  ("660f65c1", "pcmpgtw"),
                                  ("660f63c1", "packsswb")):
                data = bytes.fromhex(hex_bytes) + b"\x00" * 8
                row = module.decode(lambda va, count: data[:count], 0)
                self.assertEqual(row.op, op, module.__name__)

    def test_packed_word_multiply_step(self):
        left = pack([0x0002, 0xFFFF, 0x8000, 0x7FFF,
                     0x1234, 0xFF00, 0x0000, 0x4000])
        right = pack([0x0003, 0xFFFF, 0x0002, 0x0002,
                      0x0010, 0x0100, 0xFFFF, 0x4000])
        expected = {
            # Low halves; lane products never carry into the
            # neighbouring lane (0x8000*2 wraps to 0 in-lane).
            "660fd5c1": pack([0x0006, 0x0001, 0x0000, 0xFFFE,
                              0x2340, 0x0000, 0x0000, 0x0000]),
            # High halves of unsigned products: 0xFFFF*0xFFFF
            # gives 0xFFFE, unlike the signed form below.
            "660fe4c1": pack([0x0000, 0xFFFE, 0x0001, 0x0000,
                              0x0001, 0x00FF, 0x0000, 0x1000]),
            # High halves of signed products: (-1)*(-1)=1 gives
            # 0, -32768*2 and -256*256 give 0xFFFF.
            "660fe5c1": pack([0x0000, 0x0000, 0xFFFF, 0x0000,
                              0x0001, 0xFFFF, 0x0000, 0x1000]),
        }
        for module in MODULES:
            for hex_bytes, want in expected.items():
                _, m = run(module, hex_bytes, {0: left, 1: right})
                self.assertEqual(m.xmm[0], want,
                                 (module.__name__, hex_bytes))
                self.assertTrue(m.cf and m.zf and m.sf and m.of
                                and m.pf, module.__name__)
            # REX.B form reads the source from xmm9.
            _, m = run(module, "66410fe5c1", {0: left, 9: right})
            self.assertEqual(m.xmm[0], expected["660fe5c1"],
                             module.__name__)


if __name__ == "__main__":
    unittest.main()
