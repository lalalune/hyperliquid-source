import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import element_builder_static as m


def census(texts):
    rows = {}
    addr = 0x1000
    for text in texts:
        rows[addr] = ('90', text)
        addr += 4
    with mock.patch.object(m, '_decode', return_value=rows):
        return m._census_body(None, None, 0x1000, addr)


class ElementBuilderTaintTest(unittest.TestCase):
    def test_shifted_element_address_still_counts_as_head_store(self):
        out = census(['imul $0xb0,%rax', 'shl $0x3,%rax',
                      'movq $0x0,(%rax)', 'ret'])
        self.assertEqual(out['head_stores'], [0x1008])

    def test_unary_and_bitwise_ops_keep_element_taint(self):
        for op in ('inc %rax', 'neg %rax', 'and $0x7f,%rax',
                   'or $0x8,%rax', 'xor $0x8,%rax', 'shr $0x2,%rax'):
            with self.subTest(op=op):
                out = census(['imul $0xb8,%rax', op,
                              'movq $0x0,(%rax)', 'ret'])
                self.assertEqual(out['head_stores'], [0x1008])

    def test_and_zero_severs_element_taint(self):
        out = census(['imul $0xb0,%rax', 'and $0x0,%rax',
                      'movq $0x0,(%rax)', 'ret'])
        self.assertEqual(out['head_stores'], [])

    def test_self_subtract_severs_element_taint(self):
        out = census(['imul $0xb0,%rax', 'sub %rax,%rax',
                      'movq $0x0,(%rax)', 'ret'])
        self.assertEqual(out['head_stores'], [])
        # Subtracting a different register keeps the derivation.
        out = census(['imul $0xb0,%rax', 'sub %rcx,%rax',
                      'movq $0x0,(%rax)', 'ret'])
        self.assertEqual(out['head_stores'], [0x1008])

    def test_untainted_store_is_not_a_head_store(self):
        out = census(['mov $0x40,%rax', 'shl $0x3,%rax',
                      'movq $0x0,(%rax)', 'ret'])
        self.assertEqual(out['head_stores'], [])


if __name__ == '__main__':
    unittest.main()
