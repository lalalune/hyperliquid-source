import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import twin_caller_index_use_static as tw  # noqa: E402


class WritesRegFormsTest(unittest.TestCase):
    """capture_reassigned relies on writes_reg seeing every write."""

    def test_destination_writes_are_seen(self):
        for mnemonic, ops in [
                ('movsxd', 'rax, eax'), ('sete', 'al'),
                ('cmove', 'rax, rcx'), ('xchg', 'rcx, rax'),
                ('adc', 'rax, rcx'), ('sal', 'rax, 2'),
                ('popcnt', 'rax, rcx'), ('movbe', 'rax, QWORD PTR [rcx]'),
                ('bts', 'rax, 3'), ('cvttsd2si', 'rax, xmm0')]:
            self.assertTrue(tw.writes_reg(mnemonic, ops, 'rax'),
                            f'{mnemonic} {ops}')

    def test_pure_destination_is_not_a_read(self):
        self.assertFalse(tw.reads_reg('movsxd', 'rax, ecx', 'rax'))
        self.assertTrue(tw.reads_reg('movsxd', 'rcx, eax', 'rax'))
        self.assertFalse(tw.reads_reg('sete', 'al', 'rax'))
        self.assertTrue(tw.reads_reg('sete', 'BYTE PTR [rax]', 'rax'))
        # cmov/xchg genuinely read the destination register.
        self.assertTrue(tw.reads_reg('cmove', 'rax, rcx', 'rax'))
        self.assertTrue(tw.reads_reg('xchg', 'rax, rcx', 'rax'))

    def test_stores_and_read_only_forms_do_not_write(self):
        self.assertFalse(tw.writes_reg('mov', 'QWORD PTR [rbx], rax',
                                       'rax'))
        self.assertFalse(tw.writes_reg('cmp', 'rax, rcx', 'rax'))
        self.assertFalse(tw.writes_reg('sete', 'BYTE PTR [rbx]', 'rax'))


if __name__ == '__main__':
    unittest.main()
