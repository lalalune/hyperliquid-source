"""Query-order controls for aggregate_total() in
tools/spinlock_aggregate_total_115.py: a missing buffer-size host
field must refuse before either +0x78 query fires.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module():
    source = (ROOT / 'tools' / 'spinlock_aggregate_total_115.py').read_text(encoding='utf-8')
    ns = {}
    exec(compile(source, 'spinlock_aggregate_total_115.py', 'exec'), ns)
    return ns


def host(**over):
    base = {k: 0 for k in ('f0_shift', 'f928', 'f938', 'f940', 'f948',
                           'f950', 'f960', 'f9d0', 'f9e0', 'c88', 'c98')}
    base.update(over)
    return base


class QueryOrderTests(unittest.TestCase):
    def test_missing_bufsize_field_refuses_before_queries(self):
        aggregate_total = load_module()['aggregate_total']
        for drop in ('c88', 'c98'):
            calls = []
            bad = host()
            del bad[drop]
            with self.subTest(drop=drop):
                with self.assertRaisesRegex(ValueError, 'missing host field'):
                    aggregate_total(bad, [0],
                                    lambda: calls.append('a50') or 0,
                                    lambda: calls.append('a58') or 0)
                self.assertEqual(calls, [])

    def test_valid_host_unchanged(self):
        aggregate_total = load_module()['aggregate_total']
        out = aggregate_total(host(), [0], lambda: 0, lambda: 0)
        self.assertEqual(out['result'], 56)
        self.assertEqual(out['bufsize'], 56)


if __name__ == '__main__':
    unittest.main()
