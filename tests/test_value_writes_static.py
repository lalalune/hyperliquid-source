import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import argument_producers_static as argument_producers
import element_argument_static as element_argument


ROWS = {
    0x1000: ('', 'mov %rax,%r12'),
    0x1004: ('', 'cmp $0x2,%r12'),
    0x1008: ('', 'test %r12,%r12'),
    0x100C: ('', 'cmpb $0x0,%r12b'),
    0x1010: ('', 'bt $0x3,%r12'),
    0x1014: ('', 'add $0x8,%r12'),
    0x1018: ('', 'inc %r12'),
    0x101C: ('', 'bts $0x3,%r12'),
}


class ValueWritesTest(unittest.TestCase):
    def test_comparisons_are_not_value_writes(self):
        # cmp/test/bt read %r12 without writing it; only the mov,
        # add, inc and bts rows write the register.
        for module in (argument_producers, element_argument):
            with self.subTest(module=module.__name__):
                self.assertEqual(
                    module._value_writes(ROWS, 'r12', 0x2000),
                    [0x1000, 0x1014, 0x1018, 0x101C])


if __name__ == '__main__':
    unittest.main()
