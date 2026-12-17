"""GOTTPOFF IE->LE add->lea cannot name rsp/r12 in a three-byte rewrite.

`lea reg, disp32(reg)` with ModRM rm=100 requires a SIB byte, so the
three-byte form `48 8d a4 <disp32>` decodes as a SIB-addressed lea with a
shifted displacement, not `lea rsp, disp32(rsp)`. Only the add-imm32 form
is a valid three-byte rewrite for that register field.
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from byte_progress import compare, relaxation_bytes


def window(source_prefix, target_prefix):
    return (bytes.fromhex(source_prefix) + b'\x00' * 4 + b'\x90',
            bytes.fromhex(target_prefix) + b'\x11\x22\x33\x44' + b'\x90')


class GottpoffRspLeaTests(unittest.TestCase):
    def test_rsp_add_lea_form_is_not_a_relaxation(self):
        source, target = window('480325', '488da4')
        self.assertIsNone(relaxation_bytes(source, target, 3, 22, 'gottpoff-ie-le'))
        with self.assertRaisesRegex(ValueError, 'Relaxation bytes differ'):
            compare(source, target, [{'offset': 3, 'kind': 22, 'addend': 0,
                                      'relaxation': 'gottpoff-ie-le'}])

    def test_r12_add_lea_form_is_not_a_relaxation(self):
        source, target = window('4c0325', '4d8da4')
        self.assertIsNone(relaxation_bytes(source, target, 3, 22, 'gottpoff-ie-le'))

    def test_rsp_add_imm_form_still_qualifies(self):
        source, target = window('480325', '4881c4')
        self.assertEqual(relaxation_bytes(source, target, 3, 22, 'gottpoff-ie-le'),
                         {0, 1, 2})

    def test_rax_add_lea_form_still_qualifies(self):
        source, target = window('480305', '488d80')
        self.assertEqual(relaxation_bytes(source, target, 3, 22, 'gottpoff-ie-le'),
                         {0, 1, 2})


if __name__ == '__main__':
    unittest.main()
