"""Packed shifts by xmm/m128 (66 0F D1/D2/D3/E1/E2/F1/F2/F3) in the shared #115 decoder.

The decoder previously produced psllw/psrlw/psraw/pslld/psrad/psllq only from the
immediate forms (66 0F 71/72/73), so the register and memory count forms raised
"undecodable opcode 0xf". The step read row.b[1] directly as the count, which for a
register or memory source is a register index or None instead of the shift count.
"""

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115

SHIFTS = [(0xD1, "psrlw"), (0xD2, "psrld"), (0xD3, "psrlq"),
          (0xE1, "psraw"), (0xE2, "psrad"),
          (0xF1, "psllw"), (0xF2, "pslld"), (0xF3, "psllq")]


def window(raw):
    data = bytes(raw) + b"\x90" * 16
    return lambda va, count: data[va:va + count]


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i) for i, v in enumerate(lanes))


class FakeMemory:
    def __init__(self, raw):
        self.raw = raw

    def read(self, addr, count):
        return int.from_bytes(self.raw[addr:addr + count], "little")

    def bytes_at(self, addr, count):
        return self.raw[addr:addr + count]


class ShiftDecodeTests(unittest.TestCase):
    def test_decode_66_0f_d1_to_f3(self):
        for opcode, name in SHIFTS:
            with self.subTest(op=name):
                row = x86_115.decode(window([0x66, 0x0F, opcode, 0xC1]), 0)
                self.assertEqual((row.op, row.size, row.width), (name, 4, 16))

    def test_decode_without_66_stays_undecodable(self):
        for opcode, name in SHIFTS:
            with self.subTest(op=name):
                with self.assertRaises(x86_115.EvidenceError):
                    x86_115.decode(window([0x0F, opcode, 0xC1]), 0)

    def test_immediate_forms_still_decode(self):
        self.assertEqual(x86_115.decode(window([0x66, 0x0F, 0x71, 0xD0, 0x04]), 0).op, "psrlw")
        self.assertEqual(x86_115.decode(window([0x66, 0x0F, 0x72, 0xE0, 0x04]), 0).op, "psrad")
        self.assertEqual(x86_115.decode(window([0x66, 0x0F, 0x73, 0xF0, 0x04]), 0).op, "psllq")


class ShiftStepTests(unittest.TestCase):
    def run_op(self, raw, xmm):
        machine = x86_115.Machine(None)
        for index, value in xmm.items():
            machine.xmm[index] = value
        machine.step(x86_115.decode(window(raw), 0))
        return machine.xmm[0]

    def test_psllw_count_from_xmm_low_qword(self):
        result = self.run_op([0x66, 0x0F, 0xF1, 0xC1],
                             {0: pack([0x0001, 0x8000, 0, 0], 2), 1: 4})
        self.assertEqual(result, pack([0x0010, 0x0000, 0, 0], 2))

    def test_psllw_count_above_lane_width_is_zero(self):
        result = self.run_op([0x66, 0x0F, 0xF1, 0xC1],
                             {0: pack([0xFFFF, 0x1234, 0, 0], 2), 1: 16})
        self.assertEqual(result, 0)

    def test_psraw_count_above_lane_width_sign_fills(self):
        result = self.run_op([0x66, 0x0F, 0xE1, 0xC1],
                             {0: pack([0x8000, 0x7FFF, 0, 0], 2), 1: 20})
        self.assertEqual(result, pack([0xFFFF, 0x0000, 0, 0], 2))

    def test_psrlw_by_register_count(self):
        result = self.run_op([0x66, 0x0F, 0xD1, 0xC1],
                             {0: pack([0xFF00, 0x00F0, 0, 0], 2), 1: 4})
        self.assertEqual(result, pack([0x0FF0, 0x000F, 0, 0], 2))

    def test_pslld_and_psrad_by_register_count(self):
        result = self.run_op([0x66, 0x0F, 0xF2, 0xC1], {0: 0x00000001, 1: 3})
        self.assertEqual(result, 0x00000008)
        result = self.run_op([0x66, 0x0F, 0xE2, 0xC1], {0: 0x80000000, 1: 4})
        self.assertEqual(result, 0xF8000000)
        result = self.run_op([0x66, 0x0F, 0xE2, 0xC1], {0: 0x80000000, 1: 40})
        self.assertEqual(result, 0xFFFFFFFF)

    def test_psllq_and_psrlq_by_register_count(self):
        result = self.run_op([0x66, 0x0F, 0xF3, 0xC1], {0: 1, 1: 4})
        self.assertEqual(result, 16)
        result = self.run_op([0x66, 0x0F, 0xF3, 0xC1], {0: 1, 1: 64})
        self.assertEqual(result, 0)
        result = self.run_op([0x66, 0x0F, 0xD3, 0xC1], {0: 0x10, 1: 4})
        self.assertEqual(result, 1)

    def test_immediate_form_still_shifts_by_immediate(self):
        result = self.run_op([0x66, 0x0F, 0x72, 0xF0, 0x04], {0: 1})
        self.assertEqual(result, 16)

    def test_memory_count_source(self):
        machine = x86_115.Machine(None)
        machine.xmm[0] = pack([0x0010, 0, 0, 0], 2)
        machine.memory = FakeMemory(bytes([2]) + bytes(31))
        machine.step(x86_115.decode(window([0x66, 0x0F, 0xF1, 0x00]), 0))
        self.assertEqual(machine.xmm[0], pack([0x0040, 0, 0, 0], 2))


if __name__ == "__main__":
    unittest.main()
