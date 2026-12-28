import pathlib, struct, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class CmppdPredicateTests(unittest.TestCase):
    def run_pred(self, pred, left, right):
        # 66 0F C2 CA ib: cmppd xmm1, xmm2, imm8
        row = x86_115.decode(window([0x66, 0x0F, 0xC2, 0xCA, pred]), 0)
        self.assertEqual(row.op, "cmppd")
        machine = x86_115.Machine(None)
        machine.xmm[1] = bits(left[1]) << 64 | bits(left[0])
        machine.xmm[2] = bits(right[1]) << 64 | bits(right[0])
        machine.step(row)
        return machine.xmm[1]

    def test_all_predicates_ordered_and_unordered(self):
        # Lanes: (1.0 vs 2.0) and (NaN vs 2.0); mask of true lanes.
        expect = [0, 1, 1, 2, 3, 2, 2, 1]
        for pred in range(8):
            result = self.run_pred(pred, (1.0, float("nan")), (2.0, 2.0))
            want = ((1 << 64) - 1 if expect[pred] & 1 else 0) | \
                   (((1 << 64) - 1) << 64 if expect[pred] & 2 else 0)
            self.assertEqual(result, want, pred)

    def test_equal_lanes(self):
        for pred, hit in ((0, 1), (1, 0), (2, 1), (3, 0),
                          (4, 0), (5, 1), (6, 0), (7, 1)):
            result = self.run_pred(pred, (2.0, 2.0), (2.0, 2.0))
            want = ((1 << 128) - 1) if hit else 0
            self.assertEqual(result, want, pred)

    def test_imm8_masked_to_three_bits(self):
        # 0xFA & 7 == 2 (LE): 1.0 <= 2.0 true, NaN <= 2.0 false.
        result = self.run_pred(0xFA, (1.0, float("nan")), (2.0, 2.0))
        self.assertEqual(result, (1 << 64) - 1)


if __name__ == "__main__":
    unittest.main()
