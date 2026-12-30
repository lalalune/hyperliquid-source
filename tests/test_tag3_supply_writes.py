import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))

import tag3_supply_static as m  # noqa: E402

RCX = {'%rcx', '%ecx', '%cl', '%ch'}
RDX = {'%rdx', '%edx', '%dl', '%dh'}


class WritesRegTest(unittest.TestCase):
    """reg_write_scan backs the 'no other rcx write' claim (#115)."""

    def test_implicit_and_alias_writes_are_seen(self):
        rows = [
            ('mov %ax,%cx', RCX),
            ('lea 0x10(%rip),%rcx # 5ce0000 <x>', RCX),
            ('xchg %rcx,%rax', RCX),
            ('lock xadd %rdx,0x10(%rbx)', RDX),
            ('mul %rbx', RDX),
            ('div %rbx', RDX),
            ('imul %rbx', RDX),
            ('cdq', RDX),
            ('cqo', RDX),
            ('loop 5ce0000', RCX),
            ('rep movsb', RCX),
            ('cmpxchg %rbx,0x10(%rsi)', {'%rax'}),
            ('mov %rax,%rcx', RCX),
            ('pop %rcx', RCX),
        ]
        for text, regs in rows:
            self.assertTrue(m._writes_reg(text, regs), text)

    def test_read_only_and_other_reg_forms_stay_excluded(self):
        rows = [
            ('cmp %rax,%rcx', RCX),
            ('test %rcx,%rcx', RCX),
            ('bt $1,%rcx', RCX),
            ('mov %rcx,%rax', RCX),
            ('mov %rax,0x10(%rbx,%rcx,4)', RCX),
            ('movslq %eax,%rax', RCX),
            ('imul $3,%rax,%rbx', RDX),
            ('push %rcx', RCX),
            ('shl %cl,%rax', RCX),
        ]
        for text, regs in rows:
            self.assertFalse(m._writes_reg(text, regs), text)


if __name__ == '__main__':
    unittest.main()
