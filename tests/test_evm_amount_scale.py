"""Regression tests for Machine.cmov in the shared x86-64 integer emulator.

A not-taken CMOV must not touch its destination (x86 writes the destination
only when the condition holds; there is no zero-extension on the not-taken
path) and must not consume its source. The old handler read the source
eagerly and wrote the destination back on the 32-bit not-taken path, which
raised Unmodelled on states the real hardware models fine.
"""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import evm_amount_scale as engine


class _NoImage:
    def in_rodata(self, *args):
        return False

    def read(self, *args):
        raise engine.Unmodelled('Only synthetic RAM allowed')


def _machine(insns):
    machine = engine.Machine(insns, _NoImage(), {})
    machine.reset()
    return machine


class CmovTests(unittest.TestCase):
    def test_not_taken_leaves_partially_known_destination_untouched(self):
        # mov al, 5 -> only the low byte of eax is known; a not-taken
        # 32-bit cmov must leave eax exactly as it is, not re-read it.
        machine = _machine([
            (0x1000, 'mov', (('r', engine.RAX, 1), ('i', 5)), 0x1001),
            (0x1001, 'cmove', (('r', engine.RAX, 4), ('r', engine.RBX, 4)), 0x1002),
        ])
        machine.setreg(engine.RBX, 0x11223344)
        machine.zf = False
        machine.run(0x1000, stop=(0x1002,))
        self.assertEqual(machine.regs[engine.RAX], 5)
        self.assertEqual(machine.known[engine.RAX], 0xff)

    def test_not_taken_does_not_read_unknown_source(self):
        # ebx is never set: a not-taken cmov must not consume it.
        machine = _machine([
            (0x1000, 'cmove', (('r', engine.RAX, 4), ('r', engine.RBX, 4)), 0x1001),
        ])
        machine.setreg(engine.RAX, 0xDEADBEEF)
        machine.zf = False
        machine.run(0x1000, stop=(0x1001,))
        self.assertEqual(machine.regs[engine.RAX], 0xDEADBEEF)
        self.assertEqual(machine.known[engine.RAX], engine.MASK)

    def test_taken_writes_source(self):
        machine = _machine([
            (0x1000, 'cmove', (('r', engine.RAX, 4), ('r', engine.RBX, 4)), 0x1001),
        ])
        machine.setreg(engine.RAX, 0xDEADBEEF)
        machine.setreg(engine.RBX, 0x11223344)
        machine.zf = True
        machine.run(0x1000, stop=(0x1001,))
        self.assertEqual(machine.regs[engine.RAX], 0x11223344)
        self.assertEqual(machine.known[engine.RAX], engine.MASK)

    def test_taken_with_unknown_source_still_raises(self):
        # Control: a TAKEN cmov does consume its source, so an unknown
        # source must still abort the model.
        machine = _machine([
            (0x1000, 'cmove', (('r', engine.RAX, 4), ('r', engine.RBX, 4)), 0x1001),
        ])
        machine.setreg(engine.RAX, 0xDEADBEEF)
        machine.zf = True
        with self.assertRaises(engine.Unmodelled):
            machine.run(0x1000, stop=(0x1001,))


if __name__ == '__main__':
    unittest.main()
