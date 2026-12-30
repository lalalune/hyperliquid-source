from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT_DIR), str(ROOT_DIR / 'tools')]

import config_fetch_static
import gate_postcheck_static
import key_consumers_static
import phase_producer_static
import spawn_payload_fields_static

MODULES = (
    spawn_payload_fields_static,
    phase_producer_static,
    key_consumers_static,
    gate_postcheck_static,
    config_fetch_static,
)


def line(va, ins):
    return f'  {va:x}:\t48 8b 04 cb\t{ins}'


TEXT = '\n'.join([
    line(0x1000, 'mov rax,QWORD PTR [rbx+rcx*8]'),
    line(0x1010, 'mov QWORD PTR [rbx+rcx*4+0x10],rax'),
    line(0x1020, 'lea rax,[rbx+rcx*2-0x10]'),
    line(0x1030, 'cmp QWORD PTR [rbx+rcx*8],0x0'),
    line(0x1040, 'mov rax,QWORD PTR [rbx+rcx*1+0x20]'),
    line(0x1050, 'mov rax,QWORD PTR [rbx+rcx]'),
    line(0x1060, 'mov rax,QWORD PTR [rbx+0x10]'),
    line(0x1070, 'mov QWORD PTR [rbx-0x8],rax'),
    line(0x1080, 'mov rax,QWORD PTR [rbx+rcx*1]'),
    line(0x1090, 'mov rax,QWORD PTR [rdx+rcx*8]'),
])


class ClassifyAccessesScaledIndexTest(unittest.TestCase):

    def test_scaled_index_accesses_are_censused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                stores, loads, leas, other_dst = \
                    module.classify_accesses(TEXT, {'rbx'})
                self.assertEqual(loads, {'rbx': {
                    'index': [0x1000, 0x1040, 0x1050, 0x1080],
                    '+0x10': [0x1060],
                }})
                self.assertEqual(stores, {'rbx': {
                    'index': [0x1010],
                    '-0x8': [0x1070],
                }})
                self.assertEqual(leas, {'rbx': {'index': [0x1020]}})
                self.assertEqual(other_dst, {'rbx': {'index': [0x1030]}})


if __name__ == '__main__':
    unittest.main()
