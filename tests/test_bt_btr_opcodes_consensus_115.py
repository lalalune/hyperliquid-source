import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115  # noqa: E402
import consensus_round_floor_115  # noqa: E402
import consensus_signer_front_115  # noqa: E402

TOOLS = (
    consensus_block_batch_115,
    consensus_round_floor_115,
    consensus_signer_front_115,
)


class _Image:
    # Register-only steps never read the image.
    def relative(self):
        return {}


def run(tool, code, rax, rbx):
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx & 0xFFFFFFFFFFFFFFFF
    machine.step(insn)
    return insn, machine


def run_mem(tool, code, data, index, base_offset=0):
    # 48 0f a3 18 = bt [rax], rbx; 48 0f b3 18 = btr [rax], rbx.
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    machine.memory.put_bytes(tool.HEAP_BASE, bytes(data))
    machine.regs[tool.RAX] = tool.HEAP_BASE + base_offset
    machine.regs[tool.RBX] = index & 0xFFFFFFFFFFFFFFFF
    machine.step(insn)
    return insn, machine


class BtBtrOpcodeTests(unittest.TestCase):
    def test_decode_names(self):
        # 0f a3 = BT, 0f ab = BTS, 0f b3 = BTR, 0f bb = BTC (register
        # index); 0f ba /4-/7 = BT/BTS/BTR/BTC (immediate index).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for opcode, op in ((0xA3, "bt"), (0xAB, "bts"),
                                   (0xB3, "btr"), (0xBB, "btc")):
                    insn, _ = run(tool, [0x48, 0x0F, opcode, 0xD8], 0, 0)
                    self.assertEqual(insn.op, op)
                for modrm, op in ((0xE0, "bt"), (0xE8, "bts"),
                                  (0xF0, "btr"), (0xF8, "btc")):
                    insn, _ = run(tool, [0x48, 0x0F, 0xBA, modrm, 0x05], 0, 0)
                    self.assertEqual(insn.op, op)

    def test_bt_reg_sets_cf_without_clearing_bit(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                _, machine = run(tool, [0x48, 0x0F, 0xA3, 0xD8], 0xFF, 3)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)
                _, machine = run(tool, [0x48, 0x0F, 0xA3, 0xD8], 0xF7, 3)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)

    def test_btr_reg_clears_bit(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                _, machine = run(tool, [0x48, 0x0F, 0xB3, 0xD8], 0xFF, 3)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                _, machine = run(tool, [0x48, 0x0F, 0xB3, 0xD8], 0xF7, 3)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)

    def test_bt_mem_index_not_masked(self):
        # Memory destination: the register index is a signed bit offset
        # from the base address, not masked to the operand width, so
        # index 64 tests bit 0 of the byte at base + 8.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                data = bytearray(16)
                data[8] = 0x01
                _, machine = run_mem(tool, [0x48, 0x0F, 0xA3, 0x18], data, 64)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 8, 1), 0x01)

    def test_btr_mem_negative_index(self):
        # Index -8 addresses bit 0 of the byte at base - 1; BTR clears
        # only that bit.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                data = bytearray(16)
                data[7] = 0xFF
                _, machine = run_mem(
                    tool, [0x48, 0x0F, 0xB3, 0x18], data, -8, base_offset=8
                )
                self.assertTrue(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 7, 1), 0xFE)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 8, 1), 0x00)

    def test_bt_imm_still_works(self):
        # 48 0f ba e0 05 = bt rax, 5; immediate index stays masked.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                _, machine = run(tool, [0x48, 0x0F, 0xBA, 0xE0, 0x05], 0xFF, 0)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)


if __name__ == "__main__":
    unittest.main()
