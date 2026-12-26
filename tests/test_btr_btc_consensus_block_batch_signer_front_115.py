import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115 as batch  # noqa: E402
import consensus_signer_front_115 as signer  # noqa: E402

TARGETS = (batch, signer)


class BtrBtcTests(unittest.TestCase):
    def step_bytes(self, target, code, rax=0, rbx=0):
        buf = bytes(code) + b"\x90" * 16
        row = target.decode(lambda va, n: buf[va - 0x1000 : va - 0x1000 + n], 0x1000)
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16
        m.regs[0] = rax
        m.regs[3] = rbx
        m.cf = m.zf = m.sf = m.of = m.pf = False
        m.step(row)
        return row, m

    def test_btr_btc_register_forms_clear_and_complement(self):
        for target in TARGETS:
            # 48 0f b3 d8 = btr rax, rbx: CF gets the old bit, bit is cleared.
            row, m = self.step_bytes(target, b"\x48\x0f\xb3\xd8", rax=0xFF, rbx=3)
            self.assertEqual((row.op, row.width), ("btr", 8))
            self.assertEqual(m.regs[0], 0xF7)
            self.assertTrue(m.cf)
            row, m = self.step_bytes(target, b"\x48\x0f\xb3\xd8", rax=0xF7, rbx=3)
            self.assertEqual(m.regs[0], 0xF7)
            self.assertFalse(m.cf)
            # 48 0f bb d8 = btc rax, rbx: CF gets the old bit, bit toggles.
            row, m = self.step_bytes(target, b"\x48\x0f\xbb\xd8", rax=0xF7, rbx=3)
            self.assertEqual(row.op, "btc")
            self.assertEqual(m.regs[0], 0xFF)
            self.assertFalse(m.cf)
            row, m = self.step_bytes(target, b"\x48\x0f\xbb\xd8", rax=0xFF, rbx=3)
            self.assertEqual(m.regs[0], 0xF7)
            self.assertTrue(m.cf)

    def test_bts_btr_btc_immediate_forms(self):
        for target in TARGETS:
            # 48 0f ba e8 05 = bts rax, 5; /6 (f0) = btr; /7 (f8) = btc.
            row, m = self.step_bytes(target, b"\x48\x0f\xba\xe8\x05", rax=0x0)
            self.assertEqual(row.op, "bts")
            self.assertEqual(m.regs[0], 0x20)
            self.assertFalse(m.cf)
            row, m = self.step_bytes(target, b"\x48\x0f\xba\xf0\x05", rax=0xFF)
            self.assertEqual(row.op, "btr")
            self.assertEqual(m.regs[0], 0xDF)
            self.assertTrue(m.cf)
            row, m = self.step_bytes(target, b"\x48\x0f\xba\xf8\x05", rax=0xFF)
            self.assertEqual(row.op, "btc")
            self.assertEqual(m.regs[0], 0xDF)
            self.assertTrue(m.cf)
            # Existing /4 bt imm8 still only sets CF.
            row, m = self.step_bytes(target, b"\x48\x0f\xba\xe0\x05", rax=0xFF)
            self.assertEqual(row.op, "bt")
            self.assertEqual(m.regs[0], 0xFF)
            self.assertTrue(m.cf)

    def test_bit_index_masked_and_32bit_zero_extends(self):
        for target in TARGETS:
            # Register bit index is masked to the operand width (67 -> bit 3).
            row, m = self.step_bytes(target, b"\x48\x0f\xb3\xd8", rax=0xFF, rbx=67)
            self.assertEqual(m.regs[0], 0xF7)
            self.assertTrue(m.cf)
            # Immediate bit index is masked too (0x43 -> bit 3).
            row, m = self.step_bytes(target, b"\x48\x0f\xba\xf8\x43", rax=0xFF)
            self.assertEqual(m.regs[0], 0xF7)
            # 0f b3 d8 = btr eax, ebx: 32-bit result zero-extends into rax.
            row, m = self.step_bytes(
                target, b"\x0f\xb3\xd8", rax=0xFFFFFFFFFFFFFFFF, rbx=3
            )
            self.assertEqual(row.width, 4)
            self.assertEqual(m.regs[0], 0xFFFFFFF7)
            self.assertTrue(m.cf)


    def test_register_index_outside_a_memory_word_is_signed_offset(self):
        # bt/bts/btr/btc [rax], rbx: rbx is a signed bit offset there,
        # not masked and not refused outside the addressed word; the
        # byte at base + (signed_index >> 3) is addressed. Covered in
        # depth by test_bt_btr_opcodes_consensus_115.
        for target in TARGETS:
            m = target.Machine.__new__(target.Machine)
            m.regs = [0] * 16
            m.cf = m.zf = m.sf = m.of = m.pf = False
            class _Mem:
                def __init__(self):
                    self.data = bytearray(64)
                def read(self, addr, count):
                    return int.from_bytes(self.data[addr - 0x10000:addr - 0x10000 + count], "little")
                def write(self, addr, count, value):
                    self.data[addr - 0x10000:addr - 0x10000 + count] = value.to_bytes(count, "little")
            m.memory = _Mem()
            m.memory.data[40] = 0xFF  # base + 8, for index 64
            for opcode in (0xA3, 0xAB, 0xB3, 0xBB):
                buf = bytes([0x48, 0x0F, opcode, 0x18]) + b"\x90" * 16
                row = target.decode(lambda va, n: buf[va - 0x1000:va - 0x1000 + n], 0x1000)
                m.memory.data[40] = 0xFF
                m.regs[0] = 0x10000 + 32
                m.regs[3] = 64
                m.step(row)
                self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()
