"""Exact address and length checks on the live merge_redistribute verifier."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_lu_merge_redistribute as verifier  # noqa: E402

DATA = bytes(range(256)) * 64


class VaBytesExactTests(unittest.TestCase):
    def test_va_bytes_exact_int_va_and_n(self):
        def va_bytes(va, n):
            return verifier._va_bytes(DATA, va, n)

        # Bool/below-base va wrapped to the file tail before the fix;
        # negative n and past-EOF ranges returned wrong/truncated bytes.
        for va, n in [(True, 4), (float(0x1010), 4), ('0x1010', 4),
                      (0x1010, True), (0x1010, 4.0), (0x1010, None)]:
            with self.subTest(va=va, n=n):
                with self.assertRaisesRegex(TypeError, 'exact int'):
                    va_bytes(va, n)
        with self.assertRaisesRegex(ValueError, 'below .text base'):
            va_bytes(0x500, 4)
        with self.assertRaisesRegex(ValueError, 'positive'):
            va_bytes(0x1010, -4)
        with self.assertRaisesRegex(ValueError, 'positive'):
            va_bytes(0x1010, 0)
        self.assertEqual(va_bytes(0x1000 + len(DATA) - 1, 1), DATA[-1:])
        with self.assertRaisesRegex(ValueError, 'past end'):
            va_bytes(0x1000 + len(DATA) - 2, 16)
        self.assertEqual(va_bytes(0x1000, 4), DATA[:4])
        self.assertEqual(va_bytes(0x1010, 4), DATA[0x10:0x14])


if __name__ == '__main__':
    unittest.main()
