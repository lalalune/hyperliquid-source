import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import bucket_second_caller_static as bucket
import insert_return_static as insert
import predicate_chain_static as predicate
import remaining_edges_static as remaining
import loop_tail_callee_static as loop_tail
import thunk_checker_windows_static as thunk
import tls_value_object_static as tls_value


ROWS = [
    (0x1000, 'movq %rax,0x10(%rsp)'),
    (0x1005, 'addq $0x1,0x18(%rsp)'),
    (0x100A, 'subl $0x2,0x20(%rbx)'),
    (0x100F, 'andb $0xf,0x28(%rsp)'),
    (0x1014, 'orq %rcx,0x30(%rsp)'),
    (0x1019, 'xorl %eax,0x38(%rsp)'),
    (0x101E, 'incb 0x40(%rsp)'),
    (0x1023, 'decw 0x42(%rsp)'),
    (0x1028, 'negq 0x48(%rsp)'),
    (0x102D, 'setne 0x50(%rsp)'),
    (0x1032, 'movdqa %xmm0,0x60(%rsp)'),
    (0x1037, 'movss %xmm1,0x70(%rsp)'),
    (0x103C, 'popq 0x78(%rsp)'),
    # Reads/comparisons of memory are not stores.
    (0x1041, 'addq 0x10(%rsp),%rax'),
    (0x1046, 'cmpq $0x1,0x18(%rsp)'),
    (0x104B, 'btq $0x3,0x20(%rsp)'),
]
EXPECTED = [(hex(va), 'rbx' if va == 0x100A else 'rsp',
             int(text.rsplit(',', 1)[-1].split('(')[0], 16)
             if ',' in text else
             int(text.split(None, 1)[1].split('(')[0], 16))
            for va, text in ROWS[:13]]


class StoreCensusRmwSetccTest(unittest.TestCase):
    def test_rmw_setcc_and_sse_stores_are_censused(self):
        # store_census claims every memory-writing instruction, but
        # STORE_MNEMS held only mov/cmpxchg/xchg/xadd/incq/decq
        # (plus bare 'or'/'xor', which objdump never prints), so
        # addq/sub/and/orq/xorl/incb/decw/negq/setne/movdqa/
        # movss/popq stores to memory were silently dropped.
        for module in (bucket, insert, predicate, remaining):
            with self.subTest(module=module.__name__):
                module.disasm_rows = lambda data, s, e: ROWS
                self.assertEqual(
                    [(g['site'], g['base'], g['disp'])
                     for g in module.store_census(b'', 0, 0)],
                    EXPECTED)

    def test_byte_store_census_counts_setcc_and_rmw_bytes(self):
        remaining.disasm_rows = lambda data, s, e: ROWS
        self.assertEqual(
            [(g['site'], g['base'], g['disp'])
             for g in remaining.byte_store_census(b'', 0, 0)],
            [('0x100f', 'rsp', 40), ('0x101e', 'rsp', 64),
             ('0x102d', 'rsp', 80)])

    def test_body_structure_counts_rmw_setcc_and_lock_stores(self):
        # body_structure in loop_tail_callee_static and
        # tls_value_object_static censused only mov-family stores,
        # so RMW/setcc/SSE/pop stores (and any lock-prefixed
        # store) were missing from its 'stores' list.
        rows = ROWS[:13] + [
            (0x1050, 'lock addq $0x1,0x80(%rsp)'),
            (0x1055, 'addq 0x10(%rsp),%rax'),
            (0x105A, 'cmpq $0x1,0x18(%rsp)'),
        ]
        for module in (loop_tail, tls_value):
            with self.subTest(module=module.__name__):
                module.disasm_rows = lambda data, s, e: rows
                self.assertEqual(
                    module.body_structure(b'', 0, 0)['stores'],
                    [hex(va) for va, _ in ROWS[:13]] + ['0x1050'])

    def test_covering_stores_counts_rmw_setcc_with_true_widths(self):
        # covering_stores dropped every non-mov store, and
        # store_width sized setcc as 8 bytes, movss as 16 and
        # cmpxchg8b as 1, so byte coverage was wrong both ways.
        rows = [
            (0x2000, 'movb $0,0x2d0(%rbx)'),
            (0x2005, 'addb $1,0x2d0(%rbx)'),
            (0x200A, 'setne 0x2d0(%rbx)'),
            # 4-byte movss at 0x2cc ends before 0x2d0: no cover.
            (0x200F, 'movss %xmm1,0x2cc(%rbx)'),
            (0x2014, 'cmpxchg8b 0x2c9(%rbx)'),
            (0x2019, 'lock incq 0x2c9(%rbx)'),
            (0x201E, 'popq 0x2c9(%rbx)'),
        ]
        thunk.disasm_rows = lambda data, s, e: rows
        self.assertEqual(
            [(g['site'], g['mnem'], g['width'])
             for g in thunk.covering_stores(b'', 0, 0, 'rbx', 0x2d0)],
            [('0x2000', 'movb', 1), ('0x2005', 'addb', 1),
             ('0x200a', 'setne', 1), ('0x2014', 'cmpxchg8b', 8),
             ('0x2019', 'incq', 8), ('0x201e', 'popq', 8)])


if __name__ == '__main__':
    unittest.main()
