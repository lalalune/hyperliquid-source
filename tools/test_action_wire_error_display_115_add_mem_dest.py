#!/usr/bin/env python3
"""01 /r with a memory operand adds into memory, not into the base register."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import action_wire_error_display_115 as mod  # noqa: E402

VA = 0x1000


class CodeImage:
    def __init__(self, code):
        self.bytes = code + bytes(16)

    def byte(self, va):
        return self.bytes[va - VA]

    def read(self, va, n):
        return self.bytes[va - VA:va - VA + n]


def run(code_hex, rax, rcx, slot):
    """rcx also seeds the base register; [rsp-8] holds slot."""
    machine = mod.Machine(CodeImage(bytes.fromhex(code_hex) + b'\xc3'), bytes(mod.PSIZE))
    machine.r[0], machine.r[1] = rax, rcx
    machine.write(mod.SP0 - 8, slot.to_bytes(8, 'little'))
    result = machine.run(VA)
    if result != ('ret',):
        raise AssertionError(f'expected {('ret',)!r}, got {result!r}')
    return machine, int.from_bytes(machine.read(mod.SP0 - 8, 8), 'little')


class AddMemoryDestination(unittest.TestCase):
    def test_add_through_a_base_register(self):
        machine, slot = run('480101', 5, mod.SP0 - 8, 100)              # add [rcx], rax
        self.assertEqual(slot, 105)
        self.assertEqual(machine.r[1], mod.SP0 - 8)

    def test_memory_sum_wraps_at_64_bits(self):
        machine, slot = run('480141f8', 2, mod.SP0, mod.M64)            # add [rcx-8], rax
        self.assertEqual(slot, 1)
        self.assertEqual(machine.r[1], mod.SP0)

    def test_register_form_unchanged(self):
        machine, slot = run('4801c1', 5, 7, 100)                        # add rcx, rax
        self.assertEqual((machine.r[1], machine.r[0], slot), (12, 5, 100))

    def test_register_sum_wraps(self):
        self.assertEqual(run('4801c1', 2, mod.M64, 0)[0].r[1], 1)

if __name__ == '__main__':
    unittest.main()
