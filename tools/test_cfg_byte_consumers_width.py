#!/usr/bin/env python3
"""A byte access through an r64 base covers one byte, not eight."""
import os, sys, unittest
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import cfg_byte_consumers_static as mod

class WidthSuffix(unittest.TestCase):
    def test_movzbq_reads_one_byte(self):
        rows = mod.accesses([(0x1000, 'movzbq 0x9(%rbx),%rax')], {'%rbx'})
        self.assertEqual(rows[0]['width'], 1)
        self.assertEqual(mod.covering(rows, 0xa, 0xc), [])
    def test_movzwq_and_movslq_widths(self):
        rows = mod.accesses([(0x1000, 'movzwq 0x8(%rbx),%rax'),
                             (0x1008, 'movslq 0x8(%rbx),%rax')], {'%rbx'})
        self.assertEqual([r['width'] for r in rows], [2, 4])
    def test_qword_load_unchanged(self):
        rows = mod.accesses([(0x1000, 'mov 0x8(%rbx),%rax')], {'%rbx'})
        self.assertEqual(rows[0]['width'], 8)
        self.assertEqual(len(mod.covering(rows, 0xa, 0xc)), 1)

if __name__ == '__main__':
    unittest.main()
