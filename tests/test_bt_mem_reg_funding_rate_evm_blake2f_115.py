import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_blake2f_compress115  # noqa: E402
import funding_rate115  # noqa: E402

TOOLS = (funding_rate115, evm_blake2f_compress115)


def run(tool, code, rax=0, rbx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(tool.decode(lambda va, n: blob[:n], 0))
    return machine


class BtMemoryRegisterTests(unittest.TestCase):
    def test_bt_memory_register_is_signed_bit_offset(self):
        # 0F A3 03: bt [rbx], eax. Index 40 reaches byte 5 past the
        # base; index -1 reaches the byte before it. Neither is
        # masked to the dword operand width.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RBX] = tool.HEAP_BASE + 8
                machine.regs[tool.RAX] = 40
                machine.memory.write(tool.HEAP_BASE + 13, 1, 0x01)
                blob = bytes.fromhex("0fa303").ljust(16, b"\x90")
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertTrue(machine.cf)
                machine.regs[tool.RAX] = (1 << 64) - 1
                machine.memory.write(tool.HEAP_BASE + 7, 1, 0x80)
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertTrue(machine.cf)
                # BT does not modify memory.
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 7, 1), 0x80)

    def test_bt_register_index_still_masked(self):
        # 0F A3 C3: bt ebx, eax; index 37 masks to 5.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "0fa3c3", rax=37, rbx=0x20)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RBX], 0x20)

    def test_blake2f_btr_btc_register_forms(self):
        # 0F B3 C3: btr ebx, eax. 0F BB C3: btc ebx, eax.
        tool = evm_blake2f_compress115
        machine = run(tool, "0fb3c3", rax=5, rbx=0x20)
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[tool.RBX], 0)
        machine = run(tool, "0fbbc3", rax=5, rbx=0)
        self.assertFalse(machine.cf)
        self.assertEqual(machine.regs[tool.RBX], 0x20)
        machine = run(tool, "0fbbc3", rax=37, rbx=0x20)
        self.assertTrue(machine.cf)
        self.assertEqual(machine.regs[tool.RBX], 0)

    def test_blake2f_btr_btc_memory_signed_offset(self):
        # 0F B3 03: btr [rbx], eax with index 40; 0F BB 03: btc.
        tool = evm_blake2f_compress115
        machine = tool.Machine(None)
        machine.regs[tool.RBX] = tool.HEAP_BASE + 8
        machine.regs[tool.RAX] = 40
        machine.memory.write(tool.HEAP_BASE + 13, 1, 0x01)
        blob = bytes.fromhex("0fb303").ljust(16, b"\x90")
        machine.step(tool.decode(lambda va, n: blob[:n], 0))
        self.assertTrue(machine.cf)
        self.assertEqual(machine.memory.read(tool.HEAP_BASE + 13, 1), 0)
        blob = bytes.fromhex("0fbb03").ljust(16, b"\x90")
        machine.step(tool.decode(lambda va, n: blob[:n], 0))
        self.assertFalse(machine.cf)
        self.assertEqual(machine.memory.read(tool.HEAP_BASE + 13, 1), 0x01)


if __name__ == "__main__":
    unittest.main()
