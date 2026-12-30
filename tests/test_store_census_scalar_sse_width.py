import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import argument_producers_static as argument_producers
import element_argument_static as element_argument
import inner_bodies_static as inner_bodies
import innermost_records_static as innermost_records


ROWS = {
    0x1000: ('', 'movsd %xmm0,0x8(%rdx)'),
    0x1004: ('', 'movss %xmm1,0x10(%rdx)'),
    0x1008: ('', 'movd %xmm2,0x14(%rdx)'),
    0x100C: ('', 'movaps %xmm3,0x20(%rdx)'),
    0x1010: ('', 'movq %xmm4,0x30(%rdx)'),
    0x1014: ('', 'mov %rax,0x38(%rdx)'),
    0x1018: ('', 'movlps %xmm5,0x40(%rdx)'),
    0x101C: ('', 'movhps %xmm6,0x48(%rdx)'),
    0x1020: ('', 'movlpd %xmm7,0x50(%rdx)'),
    0x1024: ('', 'movhpd %xmm8,0x58(%rdx)'),
}
EXPECTED = [(0x1000, 8, 'rdx', 8), (0x1004, 16, 'rdx', 4),
            (0x1008, 20, 'rdx', 4), (0x100C, 32, 'rdx', 16),
            (0x1010, 48, 'rdx', 8), (0x1014, 56, 'rdx', 8),
            (0x1018, 64, 'rdx', 8), (0x101C, 72, 'rdx', 8),
            (0x1020, 80, 'rdx', 8), (0x1024, 88, 'rdx', 8)]


class StoreCensusScalarSseWidthTest(unittest.TestCase):
    def test_scalar_sse_stores_are_not_full_xmm_width(self):
        # movsd/movss/movd from an xmm register write only the low
        # 8/4/4 bytes; the census must not report a 16-byte store
        # (and must not drop the movd store entirely). The half-xmm
        # movlps/movhps/movlpd/movhpd stores write 8 bytes and were
        # likewise missing from the census.
        for module in (inner_bodies, innermost_records,
                       element_argument, argument_producers):
            with self.subTest(module=module.__name__):
                self.assertEqual(
                    [(a, d, b, w) for a, d, b, w, _t
                     in module._stores(ROWS)],
                    EXPECTED)


if __name__ == '__main__':
    unittest.main()
