import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import remaining_edges_static as m  # noqa: E402


class StoreCensusFormsTest(unittest.TestCase):
    """store_census claims all memory-writing instructions (#115)."""

    def census(self, rows):
        orig = m.disasm_rows
        m.disasm_rows = lambda data, start, end: rows
        try:
            return m.store_census(b'', 0, 0x10000)
        finally:
            m.disasm_rows = orig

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
            (0x1030, 'orq $1,0x10(%rbx)'),
            (0x1034, 'xorl %eax,0x10(%rbx)'),
            (0x1038, 'mov %rax,0x10(%rbx,%rcx,4)'),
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

    def test_byte_and_access_censuses_see_the_same_stores(self):
        rows = [
            (0x1000, 'movb %al,0x10(%rbx)'),
            (0x1004, 'setb 0x10(%rbx)'),
            (0x1008, 'andb $0xf,0x10(%rbx)'),
            (0x100c, 'mov %rax,0x10(%rbx,%rcx,4)'),
            (0x1010, 'addq $1,0x10(%rbx)'),
        ]
        orig = m.disasm_rows
        m.disasm_rows = lambda data, start, end: rows
        try:
            byte = m.byte_store_census(b'', 0, 0x10000)
            access = m.access_census(b'', 0, 0x10000, {0x10},
                                     bases={'rbx'})
        finally:
            m.disasm_rows = orig
        self.assertEqual([e['site'] for e in byte],
                         ['0x1000', '0x1004', '0x1008'])
        self.assertEqual([e['site'] for e in access],
                         [hex(va) for va, _ in rows])
        self.assertTrue(all(e['store'] for e in access))


    def test_exchange_pop_extract_and_avx_stores_are_censused(self):
        rows = [
            (0x1000, 'xchg 0x10(%rbx),%rax'),
            (0x1004, 'lock xchg 0x10(%rbx),%rax'),
            (0x1008, 'cmpxchg16b 0x10(%rbx)'),
            (0x100c, 'cmpxchg8b 0x10(%rbx)'),
            (0x1010, 'popq 0x10(%rbx)'),
            (0x1014, 'extractps $0,%xmm0,0x10(%rbx)'),
            (0x1018, 'pextrb $0,%xmm0,0x10(%rbx)'),
            (0x101c, 'vmovups %ymm0,0x10(%rbx)'),
            (0x1020, 'vmovdqu %xmm0,0x10(%rbx)'),
        ]
        got = self.census(rows)
        self.assertEqual([e['site'] for e in got],
                         [hex(va) for va, _ in rows])
        self.assertTrue(all(e['base'] == 'rbx' and e['disp'] == 16
                            for e in got))
        # Register pop and AVX load stay excluded.
        self.assertEqual(self.census([
            (0x1000, 'popq %rax'),
            (0x1004, 'vmovups 0x10(%rbx),%ymm0'),
        ]), [])


    def test_byte_and_access_censuses_see_exchange_forms(self):
        rows = [
            (0x1000, 'xchgb 0x10(%rbx),%al'),
            (0x1004, 'pextrb $0,%xmm0,0x10(%rbx)'),
            (0x1008, 'xchg 0x10(%rbx),%rax'),
        ]
        orig = m.disasm_rows
        m.disasm_rows = lambda data, start, end: rows
        try:
            byte = m.byte_store_census(b'', 0, 0x10000)
            access = m.access_census(b'', 0, 0x10000, {0x10},
                                     bases={'rbx'})
        finally:
            m.disasm_rows = orig
        self.assertEqual([e['site'] for e in byte],
                         ['0x1000', '0x1004'])
        self.assertEqual([e['site'] for e in access],
                         [hex(va) for va, _ in rows])
        self.assertTrue(all(e['store'] for e in access))


if __name__ == '__main__':
    unittest.main()
