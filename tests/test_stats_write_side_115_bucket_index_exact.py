"""Exact-operand controls for bucket_index() in
tools/stats_write_side_115.py. The module is exec'd directly; it has
no imports and no side effects beyond its pinned constants.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module():
    source = (ROOT / 'tools' / 'stats_write_side_115.py').read_text(encoding='utf-8')
    ns = {}
    exec(compile(source, 'stats_write_side_115.py', 'exec'), ns)
    return ns


class ExactOperandTests(unittest.TestCase):
    def test_bucket_index_requires_exact_u64(self):
        mod = load_module()
        bucket_index = mod['bucket_index']
        for bad in (True, 1.0, '1', None):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, 'exact'):
                    bucket_index(bad)
        self.assertEqual(bucket_index(0), 0)
        self.assertEqual(bucket_index(1), 0)
        self.assertEqual(bucket_index(2), 1)
        # Bits above bit 63 wrap at qword width, like record().
        self.assertEqual(bucket_index(1 << 64), bucket_index(0))
        self.assertEqual(bucket_index(mod['BOUNDARIES'][-1]),
                         len(mod['BOUNDARIES']) - 1)


if __name__ == '__main__':
    unittest.main()
