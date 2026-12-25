import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

TOOLS = (oi_fold_scale_115, oi_cap_predicate_115)


def run(tool, code, rax=0, rbx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(row)
    return machine


class XaddTests(unittest.TestCase):
    def test_xadd_dword_swaps_and_adds(self):
        # 0F C1 D8: xadd eax, ebx -> eax = eax + ebx, ebx = old eax.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "0fc1d8", rax=5, rbx=7)
                self.assertEqual(machine.regs[tool.RAX], 12)
                self.assertEqual(machine.regs[tool.RBX], 5)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.zf)

    def test_xadd_qword_carry_and_zero(self):
        # 48 0F C1 D8: xadd rax, rbx with wraparound, flags as ADD.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "480fc1d8",
                              rax=0xFFFFFFFFFFFFFFFF, rbx=1)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertEqual(machine.regs[tool.RBX],
                                 0xFFFFFFFFFFFFFFFF)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.zf)
                self.assertFalse(machine.sf)
                self.assertFalse(machine.of)

    def test_xadd_byte_overflow_preserves_upper_bits(self):
        # 0F C0 D8: xadd al, bl; 0x7f + 1 overflows signed byte range.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "0fc0d8",
                              rax=0x123456789ABCDE7F, rbx=1)
                self.assertEqual(machine.regs[tool.RAX],
                                 0x123456789ABCDE80)
                self.assertEqual(machine.regs[tool.RBX] & 0xFF, 0x7F)
                self.assertTrue(machine.of)
                self.assertTrue(machine.sf)
                self.assertFalse(machine.cf)

    def test_xadd_same_register_doubles(self):
        # 0F C1 C0: xadd eax, eax.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "0fc1c0", rax=21)
                self.assertEqual(machine.regs[tool.RAX], 42)

    def test_xadd_memory_destination(self):
        # 0F C1 03: xadd [rbx], eax.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = 3
                machine.regs[tool.RBX] = tool.HEAP_BASE
                machine.memory.write(tool.HEAP_BASE, 4, 10)
                blob = bytes.fromhex("0fc103").ljust(16, b"\x90")
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertEqual(machine.memory.read(tool.HEAP_BASE, 4), 13)
                self.assertEqual(machine.regs[tool.RAX], 10)

    def test_xadd_signed_overflow_dword(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "0fc1d8", rax=0x7FFFFFFF, rbx=1)
                self.assertEqual(machine.regs[tool.RAX], 0x80000000)
                self.assertEqual(machine.regs[tool.RBX], 0x7FFFFFFF)
                self.assertTrue(machine.of)
                self.assertFalse(machine.cf)


if __name__ == "__main__":
    unittest.main()
