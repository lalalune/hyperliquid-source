import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115 as target  # noqa: E402


class FakeMemory:
    def __init__(self):
        self.data = bytearray(64)
        self.base = 0x10000

    def read(self, addr, count):
        off = addr - self.base
        assert 0 <= off and off + count <= len(self.data)
        return int.from_bytes(self.data[off:off + count], "little")

    def write(self, addr, count, value):
        off = addr - self.base
        assert 0 <= off and off + count <= len(self.data)
        self.data[off:off + count] = (value & ((1 << (8 * count)) - 1)).to_bytes(count, "little")


class BtsrBtrMemoryOffsetTests(unittest.TestCase):
    def make_machine(self):
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.memory = FakeMemory()
        m.cf = m.of = m.zf = m.sf = m.pf = False
        return m

    def test_btsr_and_btr_signed_memory_bit_offsets(self):
        for width in (2, 4, 8):
            bits = 8 * width
            mask = (1 << bits) - 1
            for offset in (-33, -1, bits, bits + 1, bits + 17):
                with self.subTest(width=width, offset=offset):
                    m = self.make_machine()
                    base_addr = m.memory.base + 32
                    m.regs[0] = base_addr
                    m.regs[1] = offset & mask
                    mem_op = ("m", 0, None, 1, 0, False)

                    # BT (0F A3) reads bit at signed offset -> initially 0
                    m.step(target.Insn(0, 4, "bt", a=mem_op, b=("r", 1), width=width))
                    self.assertIs(m.cf, False)

                    # BTS (0F AB, decoded as "btsr") sets bit at addr + (offset >> 3), bit (offset & 7)
                    m.step(target.Insn(0, 4, "btsr", a=mem_op, b=("r", 1), width=width))
                    self.assertIs(m.cf, False)
                    expected_byte_idx = 32 + (offset >> 3)
                    expected_bit_mask = 1 << (offset & 7)
                    self.assertEqual(m.memory.data[expected_byte_idx], expected_bit_mask)
                    # Base byte must remain untouched when offset is outside [0, 8)
                    self.assertEqual(m.memory.data[32], 0)

                    # Second BT and BTS must observe CF=True
                    m.step(target.Insn(0, 4, "bt", a=mem_op, b=("r", 1), width=width))
                    self.assertIs(m.cf, True)
                    m.step(target.Insn(0, 4, "btsr", a=mem_op, b=("r", 1), width=width))
                    self.assertIs(m.cf, True)

                    # BTR (0F B3) observes CF=True and clears the bit
                    m.step(target.Insn(0, 4, "btr", a=mem_op, b=("r", 1), width=width))
                    self.assertIs(m.cf, True)
                    self.assertEqual(m.memory.data[expected_byte_idx], 0)

    def test_btsr_and_btr_register_operand_still_masks_modulo_width(self):
        for width in (2, 4, 8):
            bits = 8 * width
            m = self.make_machine()
            m.regs[0] = 0
            m.regs[1] = bits + 3  # wraps to bit 3 for register operands
            m.step(target.Insn(0, 4, "btsr", a=("r", 0), b=("r", 1), width=width))
            self.assertIs(m.cf, False)
            self.assertEqual(m.regs[0], 1 << 3)
            m.step(target.Insn(0, 4, "btr", a=("r", 0), b=("r", 1), width=width))
            self.assertIs(m.cf, True)
            self.assertEqual(m.regs[0], 0)


if __name__ == "__main__":
    unittest.main()
