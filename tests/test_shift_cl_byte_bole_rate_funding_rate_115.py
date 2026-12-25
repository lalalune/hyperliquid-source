import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_rate115  # noqa: E402
import bole_rate115  # noqa: E402

TOOLS = (bole_rate115, funding_rate115)

def run(tool, code, rax=0, rbx=0, rcx=0, rdx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RCX] = rcx
    machine.regs[tool.RDX] = rdx
    machine.step(row)
    return machine


class ShiftByClByteTests(unittest.TestCase):
    def test_shl_bl_cl_shifts_only_low_byte(self):
        # D2 E3: shl bl, cl. Upper bits of RBX survive.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "d2e3", rbx=0x1234, rcx=4)
                self.assertEqual(machine.regs[tool.RBX], 0x1240)
                self.assertTrue(machine.cf)

    def test_shr_bl_cl(self):
        # D2 EB: shr bl, cl.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "d2eb", rbx=0x1280, rcx=7)
                self.assertEqual(machine.regs[tool.RBX], 0x1201)
                self.assertFalse(machine.cf)

    def test_sar_bl_cl_sign_extends_byte(self):
        # D2 FB: sar bl, cl.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "d2fb", rbx=0x1280, rcx=7)
                self.assertEqual(machine.regs[tool.RBX], 0x12FF)

    def test_ror_bl_cl(self):
        # D2 CB: ror bl, cl.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "d2cb", rbx=0x1201, rcx=1)
                self.assertEqual(machine.regs[tool.RBX], 0x1280)
                self.assertTrue(machine.cf)

    def test_count_masked_to_five_bits(self):
        # CL=33 masks to 1 for a byte shift, like D0/D1 forms.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "d2e3", rbx=0x01, rcx=33)
                self.assertEqual(machine.regs[tool.RBX], 0x02)

    def test_memory_byte_shift_by_cl(self):
        # D2 23: shl byte [rbx], cl.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RBX] = tool.HEAP_BASE
                machine.regs[tool.RCX] = 3
                machine.memory.write(tool.HEAP_BASE, 1, 0x11)
                blob = bytes.fromhex("d223").ljust(16, b"\x90")
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertEqual(machine.memory.read(tool.HEAP_BASE, 1), 0x88)

    def test_d3_sibling_unchanged(self):
        # D3 E3: shl ebx, cl still shifts the full dword.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "d3e3", rbx=0x1234, rcx=4)
                self.assertEqual(machine.regs[tool.RBX], 0x12340)


if __name__ == "__main__":
    unittest.main()
