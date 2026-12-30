import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import predicate_chain_static as pc  # noqa: E402


class StoreCensusFormsTest(unittest.TestCase):
    """store_census claims all memory-writing instructions (#115)."""

    def census(self, rows):
        orig = pc.disasm_rows
        pc.disasm_rows = lambda data, start, end: rows
        try:
            return pc.store_census(b'', 0, 0x10000)
        finally:
            pc.disasm_rows = orig

    def test_rmw_setcc_and_sse_stores_are_censused(self):
        rows = [
            (0x1000, 'mov %rax,0x10(%rbx)'),
            (0x1004, 'sete 0x10(%rbx)'),
            (0x1008, 'addq $1,0x10(%rbx)'),
            (0x100c, 'andb $0xf,0x10(%rbx)'),
            (0x1010, 'incl 0x10(%rbx)'),
            (0x1014, 'negq 0x10(%rbx)'),
            (0x1018, 'shlq $2,0x10(%rbx)'),
            (0x101c, 'btsq $3,0x10(%rbx)'),
            (0x1020, 'movss %xmm0,0x10(%rbx)'),
            (0x1024, 'movdqu %xmm0,0x10(%rbx)'),
            (0x1028, 'lock addq $1,0x10(%rbx)'),
            (0x102c, 'xaddq %rax,0x10(%rbx)'),
            (0x1030, 'mov %rax,0x10(%rbx,%rcx,4)'),
        ]
        got = self.census(rows)
        self.assertEqual([e['site'] for e in got],
                         [hex(va) for va, _ in rows])
        self.assertTrue(all(e['base'] == 'rbx' and e['disp'] == 16
                            for e in got))

    def test_read_only_forms_stay_excluded(self):
        rows = [
            (0x1000, 'cmpq $1,0x10(%rbx)'),
            (0x1004, 'testq %rax,0x10(%rbx)'),
            (0x1008, 'btq $3,0x10(%rbx)'),
            (0x100c, 'mov 0x10(%rbx),%rax'),
            (0x1010, 'addq $1,%rax'),
        ]
        self.assertEqual(self.census(rows), [])


if __name__ == '__main__':
    unittest.main()
