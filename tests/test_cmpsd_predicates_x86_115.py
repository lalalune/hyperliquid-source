import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


ONE = 0x3FF0000000000000
TWO = 0x4000000000000000
QNAN = 0x7FF8000000000003
HIGH = 0x1122334455667788
ALL = 0xFFFFFFFFFFFFFFFF


class CmpsdPredicateTests(unittest.TestCase):
    def step(self, predicate, dest, source):
        machine = x86_115.Machine(None)
        machine.xmm[0] = HIGH << 64 | dest
        machine.xmm[1] = source
        row = x86_115.decode(window([0xF2, 0x0F, 0xC2, 0xC1, predicate]), 0)
        self.assertEqual((row.op, row.target), ("cmpsd", predicate & 7))
        machine.step(row)
        return machine.xmm[0]

    def test_all_predicates_ordered(self):
        # EQ/LT/LE/UNORD/NEQ/NLT/NLE/ORD for 1.0 against 2.0, then equal.
        expected = (0, ALL, ALL, 0, ALL, 0, 0, ALL)
        for predicate, want in enumerate(expected):
            self.assertEqual(self.step(predicate, ONE, TWO),
                             HIGH << 64 | want, predicate)
        expected = (ALL, 0, ALL, 0, 0, ALL, 0, ALL)
        for predicate, want in enumerate(expected):
            self.assertEqual(self.step(predicate, ONE, ONE),
                             HIGH << 64 | want, predicate)

    def test_all_predicates_unordered(self):
        expected = (0, 0, 0, ALL, ALL, ALL, ALL, 0)
        for predicate, want in enumerate(expected):
            self.assertEqual(self.step(predicate, ONE, QNAN),
                             HIGH << 64 | want, predicate)
            self.assertEqual(self.step(predicate, QNAN, ONE),
                             HIGH << 64 | want, predicate)

    def test_predicate_imm8_masked_to_three_bits(self):
        self.assertEqual(self.step(0xF8, ONE, ONE), HIGH << 64 | ALL)
        self.assertEqual(self.step(0xF9, ONE, TWO), HIGH << 64 | ALL)
        self.assertEqual(self.step(0xFF, ONE, QNAN), HIGH << 64)


if __name__ == "__main__":
    unittest.main()
