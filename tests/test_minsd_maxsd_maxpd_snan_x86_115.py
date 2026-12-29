import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


ONE = 0x3FF0000000000000
TWO = 0x4000000000000000
INF = 0x7FF0000000000000
SNAN = 0x7FF4000000000001
SNAN_QUIETED = 0x7FFC000000000001
NEG_SNAN = 0xFFF4000000000002
NEG_SNAN_QUIETED = 0xFFFC000000000002
QNAN = 0x7FF8000000000003
INDEFINITE = 0xFFF8000000000000
HIGH = 0x1122334455667788


class MinMaxSnanTests(unittest.TestCase):
    def step(self, raw, dest, source):
        machine = x86_115.Machine(None)
        machine.xmm[0] = dest
        machine.xmm[1] = source
        machine.step(x86_115.decode(window(raw), 0))
        return machine.xmm[0]

    def test_minsd_maxsd_source_snan_is_quieted(self):
        for raw in ([0xF2, 0x0F, 0x5D, 0xC1], [0xF2, 0x0F, 0x5F, 0xC1]):
            result = self.step(raw, HIGH << 64 | ONE, SNAN)
            self.assertEqual(result, HIGH << 64 | SNAN_QUIETED, raw)
            result = self.step(raw, HIGH << 64 | ONE, NEG_SNAN)
            self.assertEqual(result, HIGH << 64 | NEG_SNAN_QUIETED, raw)

    def test_minsd_maxsd_nan_and_zero_selection(self):
        minsd, maxsd = [0xF2, 0x0F, 0x5D, 0xC1], [0xF2, 0x0F, 0x5F, 0xC1]
        for raw in (minsd, maxsd):
            # Destination NaN: the valid second operand wins.
            self.assertEqual(self.step(raw, SNAN, TWO) & x86_115.MASK[8], TWO)
            # Source QNaN is returned unchanged.
            self.assertEqual(self.step(raw, ONE, QNAN) & x86_115.MASK[8], QNAN)
        # Equal zeros return the second operand, sign included.
        self.assertEqual(self.step(minsd, 0x8000000000000000, 0), 0)
        self.assertEqual(self.step(maxsd, 0, 0x8000000000000000),
                         0x8000000000000000)
        self.assertEqual(self.step(minsd, TWO, ONE), ONE)
        self.assertEqual(self.step(maxsd, ONE, TWO), TWO)

    def test_maxpd_lanes_quiet_source_snan(self):
        raw = [0x66, 0x0F, 0x5F, 0xC1]  # maxpd xmm0, xmm1
        result = self.step(raw, SNAN << 64 | ONE, TWO << 64 | SNAN)
        self.assertEqual(result, TWO << 64 | SNAN_QUIETED)
        result = self.step(raw, ONE << 64 | TWO, TWO << 64 | ONE)
        self.assertEqual(result, TWO << 64 | TWO)

    def test_subpd_nan_rules_match_sse_arith(self):
        raw = [0x66, 0x0F, 0x5C, 0xC1]  # subpd xmm0, xmm1
        result = self.step(raw, SNAN << 64 | INF, ONE << 64 | INF)
        self.assertEqual(result, SNAN_QUIETED << 64 | INDEFINITE)


if __name__ == "__main__":
    unittest.main()
