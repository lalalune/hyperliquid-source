import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

TOOLS = (
    staking_membership_request115,
    staking_snapshot_members115,
    staking_validator_nested_key115,
    staking_validator_reference115,
    staking_validator_snapshot115,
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
    machine.regs[tool.RBX] = rbx
    machine.step(insn)
    return machine


def run_mem(tool, code, data, index, base_offset=0):
    # 48 0f a3 18 = bt [rax], rbx; 48 0f b3 18 = btr [rax], rbx.
    window = bytes(code) + bytes(16)
    insn = tool.decode(lambda va, n: window[:n], 0)
    machine = tool.Machine(_Image())
    base = tool.HEAP_BASE + base_offset
    machine.memory.put_bytes(tool.HEAP_BASE, bytes(data))
    machine.regs[tool.RAX] = base
    machine.regs[tool.RBX] = index & 0xFFFFFFFFFFFFFFFF
    machine.step(insn)
    return machine


class BtBtrOpcodeTests(unittest.TestCase):
    def test_bt_reg_sets_cf_without_clearing_bit(self):
        # 48 0f a3 d8 = bt rax, rbx: copies the bit to CF, destination
        # is not modified (that is BTR, 0f b3).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, [0x48, 0x0F, 0xA3, 0xD8], 0xFF, 3)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)
                machine = run(tool, [0x48, 0x0F, 0xA3, 0xD8], 0xF7, 3)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)

    def test_btr_reg_clears_bit(self):
        # 48 0f b3 d8 = btr rax, rbx.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, [0x48, 0x0F, 0xB3, 0xD8], 0xFF, 3)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                machine = run(tool, [0x48, 0x0F, 0xB3, 0xD8], 0xF7, 3)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)


    def test_bt_mem_index_not_masked(self):
        # Memory destination: the register index is a signed bit offset
        # from the base address, not masked to the operand width, so
        # index 64 tests bit 0 of the byte at base + 8.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                data = [0x01] + [0] * 7 + [0x00] + [0] * 7
                machine = run_mem(tool, [0x48, 0x0F, 0xA3, 0x18], data, 64)
                self.assertFalse(machine.cf)
                data[8] = 0x01
                machine = run_mem(tool, [0x48, 0x0F, 0xA3, 0x18], data, 64)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE, 16),
                                 int.from_bytes(bytes(data), "little"))

    def test_btr_mem_index_not_masked(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                data = [0x01] + [0] * 7 + [0x03] + [0] * 7
                machine = run_mem(tool, [0x48, 0x0F, 0xB3, 0x18], data, 64)
                self.assertTrue(machine.cf)
                # Only the addressed byte (base + 8) loses bit 0.
                self.assertEqual(machine.memory.read(tool.HEAP_BASE, 1), 0x01)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 8, 1), 0x02)

    def test_bt_btr_mem_negative_index(self):
        # Index -8 from base + 8 addresses bit 0 of the byte one below
        # the base (heap + 7).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                data = [0] * 7 + [0x01] + [0] * 8
                machine = run_mem(tool, [0x48, 0x0F, 0xA3, 0x18], data, -8,
                                  base_offset=8)
                self.assertTrue(machine.cf)
                machine = run_mem(tool, [0x48, 0x0F, 0xB3, 0x18], data, -8,
                                  base_offset=8)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 7, 1), 0x00)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 8, 1), 0x00)

    def test_bt_imm_still_works(self):
        # 48 0f ba e0 03 = bt rax, 3.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, [0x48, 0x0F, 0xBA, 0xE0, 0x03], 0xFF, 0)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)

    def test_btr_imm_mem_index_masked_to_width(self):
        # 0f ba 30 28 = btr dword [rax], 40: the immediate index is
        # masked to the operand width (40 & 31 = 8), unlike the
        # register form's signed bit offset, so only bit 8 of the
        # dword at rax is tested and cleared; the byte at rax + 5
        # is outside the operand and must not be touched.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                data = [0x00, 0x01, 0x00, 0x00, 0x00, 0x01] + [0] * 10
                machine = run_mem(tool, [0x0F, 0xBA, 0x30, 0x28], data, 0)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE, 4), 0)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 5, 1), 0x01)
                data[1] = 0x00
                machine = run_mem(tool, [0x0F, 0xBA, 0x30, 0x28], data, 0)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.memory.read(tool.HEAP_BASE + 5, 1), 0x01)

    def test_btr_imm_reg_index_masked_to_width(self):
        # 0f ba f0 28 = btr eax, 40 (bit 8); 48 0f ba f0 28 =
        # btr rax, 40 (bit 40).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, [0x0F, 0xBA, 0xF0, 0x28], 0x1FF, 0)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX] & 0xFFFFFFFF, 0x0FF)
                machine = run(tool, [0x48, 0x0F, 0xBA, 0xF0, 0x28],
                              (1 << 40) | 0xFF, 0)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)


if __name__ == "__main__":
    unittest.main()
