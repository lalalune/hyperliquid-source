import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115  # noqa: E402
import consensus_round_floor_115  # noqa: E402

TOOLS = (action_timed_router_115, consensus_round_floor_115)


class _Image:
    def relative(self):
        return {}


def run(tool, code, rax=0, rbx=0):
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(insn)
    return machine


def run_mem(tool, code, data, index):
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    machine.memory.put_bytes(tool.HEAP_BASE, bytes(data))
    machine.regs[tool.RAX] = tool.HEAP_BASE
    machine.regs[tool.RBX] = index & 0xFFFFFFFFFFFFFFFF
    machine.step(insn)
    return machine


class BtFamilyTests(unittest.TestCase):
    def test_register_forms(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 48 0f a3 d8 bt rax,rbx / ab bts / b3 btr / bb btc
                m = run(tool, [0x48, 0x0F, 0xA3, 0xD8], 0xF7, 3)
                self.assertFalse(m.cf)
                self.assertEqual(m.regs[tool.RAX], 0xF7)
                m = run(tool, [0x48, 0x0F, 0xAB, 0xD8], 0xF7, 3)
                self.assertFalse(m.cf)
                self.assertEqual(m.regs[tool.RAX], 0xFF)
                m = run(tool, [0x48, 0x0F, 0xB3, 0xD8], 0xFF, 3)
                self.assertTrue(m.cf)
                self.assertEqual(m.regs[tool.RAX], 0xF7)
                m = run(tool, [0x48, 0x0F, 0xBB, 0xD8], 0xFF, 3)
                self.assertTrue(m.cf)
                self.assertEqual(m.regs[tool.RAX], 0xF7)
                # Register index is masked to operand width: 64 -> bit 0.
                m = run(tool, [0x48, 0x0F, 0xA3, 0xD8], 0x01, 64)
                self.assertTrue(m.cf)

    def test_immediate_forms(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 48 0f ba e8 03 bts rax,3 ; /4 bt, /6 btr, /7 btc
                m = run(tool, [0x48, 0x0F, 0xBA, 0xE8, 0x03], 0xF7)
                self.assertFalse(m.cf)
                self.assertEqual(m.regs[tool.RAX], 0xFF)
                m = run(tool, [0x48, 0x0F, 0xBA, 0xF0, 0x03], 0xFF)
                self.assertTrue(m.cf)
                self.assertEqual(m.regs[tool.RAX], 0xF7)
                m = run(tool, [0x48, 0x0F, 0xBA, 0xE0, 0x03], 0xFF)
                self.assertTrue(m.cf)
                self.assertEqual(m.regs[tool.RAX], 0xFF)

    def test_memory_register_index_is_signed_bit_offset(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 48 0f a3 18 bt [rax],rbx with index 64 tests byte+8 bit0,
                # not bit 0 of the qword at the base.
                data = [0x01] + [0] * 7 + [0x00] + [0] * 7
                m = run_mem(tool, [0x48, 0x0F, 0xA3, 0x18], data, 64)
                self.assertFalse(m.cf)
                # 48 0f ab 18 bts [rax],rbx index 65 sets byte+8 bit1.
                m = run_mem(tool, [0x48, 0x0F, 0xAB, 0x18], data, 65)
                self.assertFalse(m.cf)
                self.assertEqual(m.memory.read(tool.HEAP_BASE + 8, 1), 0x02)
                self.assertEqual(m.memory.read(tool.HEAP_BASE, 1), 0x01)


if __name__ == "__main__":
    unittest.main()
