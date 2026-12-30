from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT_DIR), str(ROOT_DIR / 'tools')]

from forward1_map_readback_static import MEM_STORE

STORES = [
    'mov %rax,0x10(%rbx)',
    'mov %rax,(%rbx)',
    'add %rax,(%rbx)',
    'andq $0x1,(%rbx)',
    'xor %rax,0x10(%rbx)',
    'shlq $0x2,0x10(%rbx)',
    'incq 0x10(%rbx)',
    'decq (%rbx)',
    'negq 0x10(%rbx)',
    'sete 0x10(%rbx)',
    'setne (%rbx)',
    'pop 0x10(%rbx)',
    'xchg %rax,0x10(%rbx)',
    'cmpxchg %rcx,0x10(%rbx)',
    'xadd %rax,0x10(%rbx)',
    'btsq $0x3,0x10(%rbx)',
    'lock add %rax,0x10(%rbx)',
    'lock incq (%rbx)',
    'movd %xmm0,0x10(%rbx)',
    'movss %xmm0,0x10(%rbx)',
    'movnti %rax,0x10(%rbx)',
]

NON_STORES = [
    'mov 0x10(%rbx),%rax',
    'mov (%rbx),%rax',
    'add 0x10(%rbx),%rax',
    'cmp %rax,0x10(%rbx)',
    'test %rax,%rax',
    'btq $0x3,0x10(%rbx)',
    'movsxd 0x10(%rbx),%rax',
    'lea 0x10(%rbx),%rax',
    'inc %rax',
    'push %rax',
    'call 0x1234',
]


class Forward1MemStoreTest(unittest.TestCase):

    def test_memory_stores_match(self):
        for ins in STORES:
            with self.subTest(ins=ins):
                self.assertIsNotNone(MEM_STORE.search(ins), ins)

    def test_non_stores_do_not_match(self):
        for ins in NON_STORES:
            with self.subTest(ins=ins):
                self.assertIsNone(MEM_STORE.search(ins), ins)


if __name__ == '__main__':
    unittest.main()
