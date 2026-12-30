import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import join_helper_element_static as m


def census(texts):
    rows = {}
    addr = 0x1000
    for text in texts:
        rows[addr] = ('90', text)
        addr += 4
    with mock.patch.object(m, '_decode', return_value=rows):
        return m._census_fde(None, None, 0x1000, addr)


class JoinHelperElementTaintTest(unittest.TestCase):
    def test_shifted_element_address_still_counts(self):
        _rows, _eight, elem, rng = census(
            ['imul $0xb0,%rax', 'shl $0x3,%rax',
             'movq $0x0,0x40(%rax)', 'ret'])
        self.assertEqual([r[1] for r in rng], [0x1008])
        self.assertTrue(elem or rng)

    def test_unary_and_bitwise_ops_keep_element_taint(self):
        for op in ('inc %rax', 'neg %rax', 'and $0x7f,%rax',
                   'or $0x8,%rax', 'xor $0x8,%rax', 'shr $0x2,%rax'):
            with self.subTest(op=op):
                _r, _e, _el, rng = census(
                    ['imul $0xb8,%rax', op,
                     'movq $0x0,0x40(%rax)', 'ret'])
                self.assertEqual([r[1] for r in rng], [0x1008])

    def test_zeroing_ops_sever_element_taint(self):
        for op in ('and $0x0,%rax', 'and $0,%rax', 'and $0x00,%rax',
                   'sub %rax,%rax', 'xor %rax,%rax'):
            with self.subTest(op=op):
                _r, _e, _el, rng = census(
                    ['imul $0xb0,%rax', op,
                     'movq $0x0,0x40(%rax)', 'ret'])
                self.assertEqual(rng, [])

    def test_call_clears_caller_saved_taint(self):
        _r, _e, _el, rng = census(
            ['imul $0xb0,%rax', 'call 0x2000',
             'movq $0x0,0x40(%rax)', 'ret'])
        self.assertEqual(rng, [])

    def test_untainted_store_is_not_element_derived(self):
        _r, _e, _el, rng = census(
            ['mov $0x40,%rax', 'shl $0x3,%rax',
             'movq $0x0,0x40(%rax)', 'ret'])
        self.assertEqual(rng, [])


if __name__ == '__main__':
    unittest.main()
