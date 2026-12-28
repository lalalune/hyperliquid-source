"""Exact-shape controls for require() in tools/h2_framing_115_static.py."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

import h2_framing_115_static as subject  # noqa: E402


class RequireExactTests(unittest.TestCase):
    def test_require_exact_bool_and_str(self):
        for condition in (1, 0, 'false', '', None, [1]):
            with self.subTest(condition=condition):
                with self.assertRaisesRegex(ValueError, 'exact bool'):
                    subject.require(condition, 'checked fact')
        for message in (123, None, b'x'):
            with self.subTest(message=message):
                with self.assertRaisesRegex(ValueError, 'exact str'):
                    subject.require(True, message)
        subject.require(True, 'checked fact')
        with self.assertRaisesRegex(ValueError, 'checked fact'):
            subject.require(False, 'checked fact')


class _FakeImage:
    def __init__(self, data):
        self.data = data
        self.by_name = {'.gcc_except_table':
                        {'address': 0x1000, 'offset': 0, 'size': len(data)}}

    def offset(self, va, length):
        return va - 0x1000


class TruncatedLsdaTests(unittest.TestCase):
    frame = {'lsda': 0x1000, 'start': 0x2000, 'end': 0x2100}

    def test_truncated_lsda_fails_closed_not_index_error(self):
        for data in (b'\xff', b'\xff\xff', b'\xff\x9b\x00'):
            with self.subTest(data=data.hex()):
                with self.assertRaisesRegex(ValueError, 'truncated LSDA'):
                    subject.exception_sites(_FakeImage(data), self.frame, set())

    def test_empty_call_site_table_still_parses(self):
        result = subject.exception_sites(
            _FakeImage(b'\xff\xff\x01\x00'), self.frame, set())
        self.assertEqual(result['rows'], [])


if __name__ == '__main__':
    unittest.main()
