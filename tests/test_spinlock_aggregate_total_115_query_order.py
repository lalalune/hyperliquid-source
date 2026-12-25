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

    def test_bufsize_fields_reload_after_queries(self):
        # 0x5f0e3f3 and 0x5f0e403 call the two virtuals; only then do
        # 0x5f0e406/0x5f0e40d load +0xc98/+0xc88.
        aggregate_total = load_module()['aggregate_total']
        for writer in ('a50', 'a58'):
            shared = host(c88=1, c98=1)

            def store():
                shared.update(c88=10, c98=20)
                return 0

            queries = {'a50': lambda: 0, 'a58': lambda: 0, writer: store}
            with self.subTest(writer=writer):
                out = aggregate_total(shared, [0], queries['a50'],
                                      queries['a58'])
                self.assertEqual(out['bufsize'], 8 * (10 + 4 * 20 + 7))
                self.assertEqual(out['result'], 8 * (10 + 4 * 20 + 7))

    def test_value0_fields_load_before_queries(self):
        # 0x5f0e34f..0x5f0e3f0 finish value0 before the first call.
        aggregate_total = load_module()['aggregate_total']
        shared = host(f960=8, f9e0=100)
        before = aggregate_total(dict(shared), [0], lambda: 0, lambda: 0)

        def store():
            shared['f9e0'] = 5000
            return 0

        out = aggregate_total(shared, [0], store, lambda: 0)
        self.assertEqual(out['value0'], before['value0'])


if __name__ == '__main__':
    unittest.main()
