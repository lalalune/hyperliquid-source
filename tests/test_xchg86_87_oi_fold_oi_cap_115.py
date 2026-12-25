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


class XchgTests(unittest.TestCase):
    def test_xchg_eax_ebx(self):
        # 87 D8: xchg eax, ebx (reg field is EBX, r/m is EAX).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "87d8", rax=0x11111111, rbx=0x22222222)
                self.assertEqual(m.regs[tool.RAX], 0x22222222)
                self.assertEqual(m.regs[tool.RBX], 0x11111111)

    def test_xchg_al_bl_byte_only(self):
        # 86 D8: xchg al, bl leaves the rest of both registers alone.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "86d8", rax=0x123411, rbx=0x567822)
                self.assertEqual(m.regs[tool.RAX], 0x123422)
                self.assertEqual(m.regs[tool.RBX], 0x567811)

    def test_xchg_memory_dword(self):
        # 87 18: xchg [rax], ebx
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = tool.HEAP_BASE
                machine.regs[tool.RBX] = 0xAABBCCDD
                machine.memory.write(tool.HEAP_BASE, 4, 0x11223344)
                blob = bytes.fromhex("8718").ljust(16, b"\x90")
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertEqual(machine.regs[tool.RBX], 0x11223344)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE, 4), 0xAABBCCDD)

    def test_xchg_memory_byte(self):
        # 86 18: xchg [rax], bl
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = tool.HEAP_BASE
                machine.regs[tool.RBX] = 0x1234AB
                machine.memory.write(tool.HEAP_BASE, 1, 0xCD)
                blob = bytes.fromhex("8618").ljust(16, b"\x90")
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertEqual(machine.regs[tool.RBX], 0x1234CD)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE, 1), 0xAB)

    def test_rex_w_xchg_rax_rbx(self):
        # 48 87 D8: xchg rax, rbx swaps the full 64 bits.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "4887d8", rax=0x1111111122222222, rbx=0x3333333344444444)
                self.assertEqual(m.regs[tool.RAX], 0x3333333344444444)
                self.assertEqual(m.regs[tool.RBX], 0x1111111122222222)


if __name__ == "__main__":
    unittest.main()
