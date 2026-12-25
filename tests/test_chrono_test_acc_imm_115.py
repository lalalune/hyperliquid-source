import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import chrono_parse_internal_115 as parse_tool  # noqa: E402
import chrono_tz_offset_115 as tz_tool  # noqa: E402

TOOLS = ((parse_tool, parse_tool.decode_with_bit_test), (tz_tool, tz_tool.decode_with_test_acc))
VA = 0x1000


def decode(fn, code):
    blob = code + bytes(16)
    return fn(lambda va, count: blob[va - VA:va - VA + count], VA)


class TestAccumulatorImmediate(unittest.TestCase):
    def run_case(self, tool, fn, code, rax):
        row = decode(fn, code)
        machine = tool.Machine(object())
        machine.regs[tool.cpu.RAX] = rax
        machine.cf = machine.of = True
        self.assertEqual(machine.step(row), VA + len(code))
        self.assertEqual(machine.regs[tool.cpu.RAX], rax)
        self.assertFalse(machine.cf)
        self.assertFalse(machine.of)
        return row, machine

    def test_imm32_zero_result(self):
        for tool, fn in TOOLS:
            with self.subTest(tool=tool.__name__):
                row, machine = self.run_case(tool, fn, b"\xa9" + struct.pack("<i", 0x100), 0xFFFFFFFF00001234)
                self.assertEqual((row.op, row.width, row.size, row.imm_at, row.imm_size), ("testa", 4, 5, 1, 4))
                self.assertTrue(machine.zf)
                self.assertFalse(machine.sf)
                self.assertTrue(machine.pf)

    def test_imm16_sign_bit(self):
        for tool, fn in TOOLS:
            with self.subTest(tool=tool.__name__):
                row, machine = self.run_case(tool, fn, b"\x66\xa9" + struct.pack("<h", -32768), 0x1234567880008001)
                self.assertEqual((row.width, row.size, row.imm_at, row.imm_size), (2, 4, 2, 2))
                self.assertFalse(machine.zf)
                self.assertTrue(machine.sf)
                self.assertTrue(machine.pf)

    def test_rex_w_imm32_sign_extends(self):
        for tool, fn in TOOLS:
            with self.subTest(tool=tool.__name__):
                row, machine = self.run_case(tool, fn, b"\x48\xa9" + struct.pack("<i", -1), 1 << 63)
                self.assertEqual((row.width, row.size), (8, 6))
                self.assertFalse(machine.zf)
                self.assertTrue(machine.sf)
                row, machine = self.run_case(tool, fn, b"\x48\xa9" + struct.pack("<i", 0x7FFFFFFF), (1 << 64) - 1)
                self.assertFalse(machine.zf)
                self.assertFalse(machine.sf)
                self.assertFalse(machine.pf)  # low byte 0xFF has odd parity

    def test_rep_prefix_refused_and_byte_form_still_decodes(self):
        for tool, fn in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.EvidenceError):
                    decode(fn, b"\xf3\xa9" + struct.pack("<i", 1))
                row = decode(fn, b"\xa8\x01")
                self.assertEqual((row.op, row.width, row.size), ("test", 1, 2))


if __name__ == "__main__":
    unittest.main()
