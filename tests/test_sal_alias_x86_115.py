"""Regression test for the SAL alias (group 2, reg field 6) in x86_115 (#115).

Intel's group-2 shift/rotate map defines /6 as SAL, the same operation as SHL
with the same flag rules.  The shared interpreter listed only /0-/5 and /7, so
`sal eax, 3` (`C1 F0 03`) and `sal al, cl` (`D2 F0`) were refused with
`unsupported shift`, while the per-tool copies decode reg 6 as `sal`.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def decode(raw):
    return x86_115.decode(window(raw), 0)


def run(raw, rax=0, rcx=0):
    machine = x86_115.Machine(None)
    machine.regs[x86_115.RAX] = rax
    machine.regs[x86_115.RCX] = rcx
    row = decode(raw)
    machine.step(row)
    return machine, row


class SalAliasTests(unittest.TestCase):
    def test_sal_forms_decode(self):
        for raw in ([0xC1, 0xF0, 3], [0xD1, 0xF0], [0xD3, 0xF0], [0xD0, 0xF0]):
            self.assertEqual(decode(raw).op, "sal", raw[:2])

    def test_sal_reserves_shl_semantics(self):
        # sal eax, 3 == shl eax, 3; the shared model leaves CF/OF unsupported
        machine, row = run([0xC1, 0xF0, 3], rax=0x10000001)
        self.assertEqual((row.op, machine.regs[x86_115.RAX]),
                         ("sal", 0x80000008))
        self.assertIn("cf", machine.unsupported_flags)
        # sal al, cl (cl=2): 0x41 -> 0x04, upper half kept
        machine, row = run([0xD2, 0xF0], rax=0xFF00FF41, rcx=2)
        self.assertEqual((row.op, row.width, machine.regs[x86_115.RAX]),
                         ("sal", 1, 0xFF00FF04))
        # count 0 changes neither the operand nor the flags
        machine, _ = run([0xC1, 0xF0, 0], rax=0xDEADBEEF12345678)
        self.assertEqual(machine.regs[x86_115.RAX], 0x12345678)

    def test_shl_and_other_reg_fields_unchanged(self):
        machine, row = run([0xC1, 0xE0, 3], rax=0x10000001)
        self.assertEqual((row.op, machine.regs[x86_115.RAX]), ("shl", 0x80000008))
        self.assertEqual(decode([0xD1, 0xD0]).op, "rcl")
        self.assertEqual(decode([0xD1, 0xF8]).op, "sar")


if __name__ == "__main__":
    unittest.main()
