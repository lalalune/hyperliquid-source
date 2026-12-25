"""Exact-shape controls for toff() in tools/node115_leaf_write_next.py."""
import runpy
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_toff():
    # The guarded verifier defines BASE_SIZE alongside the converter.
    return runpy.run_path(str(ROOT / 'tools' / 'node115_leaf_write_next.py'))['toff']


class ToffExactTests(unittest.TestCase):
    def test_exact_shape(self):
        toff = load_toff()
        class IntSub(int):
            pass
        for va in (True, False, 1.0, '0x1000', None, IntSub(0x1000)):
            with self.subTest(va=va):
                with self.assertRaisesRegex(TypeError, 'exact int va'):
                    toff(va)
        self.assertEqual(toff(0x1000), 0)
        self.assertEqual(toff(0x2000), 0x1000)


if __name__ == '__main__':
    unittest.main()
