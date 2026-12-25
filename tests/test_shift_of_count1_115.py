import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as scale  # noqa: E402
import hip3_subrecord_helpers_115 as hip3  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


class ShiftOfCount1Tests(unittest.TestCase):
    """Shift OF is defined for a count of 1 (Intel SDM): SHL
    MSB(result) xor CF, SHR MSB(original), SAR 0, SHLD/SHRD
    MSB(result) xor MSB(original destination). It is undefined only
    for counts above 1.

    Regression: evm_amount_scale set OF=None for every nonzero count
    and hip3_subrecord_helpers' byte SHL left OF=None, so a following
    jo/jno/seto/cmovo raised Unmodelled/Reject instead of reading the
    defined flag. Sibling x86_115/transport_lz4_stream_api_115
    emulators already model count-1 OF this way.
    """

    def machine(self, rax):
        m = scale.Machine([], None, {})
        m.pc = 0x1000
        m.setreg(0, rax)
        m.setreg(3, 0)
        return m

    def test_shl_shr_sar_count1(self):
        cases = [
            ("i_shl", 1 << 62, True),    # result MSB set, CF clear
            ("i_shl", 1 << 63, True),    # result 0, CF set
            ("i_shl", 1, False),
            ("i_shr", 1 << 63, True),    # OF = original MSB
            ("i_shr", 1, False),
            ("i_sar", (1 << 64) - 2, False),  # SAR OF is always 0
        ]
        for name, rax, of in cases:
            with self.subTest(name=name, rax=hex(rax)):
                m = self.machine(rax)
                getattr(m, name)((("r", 0, 8), ("i", 1)))
                self.assertIs(m.of, of)
                self.assertIs(m.CC["o"](m), of)

    def test_shld_shrd_count1(self):
        m = self.machine(1 << 62)
        m.i_shld((("r", 0, 8), ("r", 3, 8), ("i", 1)))
        self.assertIs(m.of, True)   # result MSB set, original clear
        m = self.machine(1 << 62)
        m.i_shrd((("r", 0, 8), ("r", 3, 8), ("i", 1)))
        self.assertIs(m.of, False)  # result and original MSB both clear

    def test_count_above_1_of_stays_unmodelled(self):
        m = self.machine(1 << 62)
        m.i_shl((("r", 0, 8), ("i", 2)))
        self.assertIsNone(m.of)

    def test_hip3_add_then_jno(self):
        # add rax, 1 ; jno +5 ; mov eax, 1 ; ret
        code = b"\x48\x83\xc0\x01\x71\x05\xb8\x01\x00\x00\x00\xc3"
        m = hip3.Machine(FakeImage(code), {})
        m.regs[0] = (1 << 63) - 1  # signed overflow: OF=1, jno not taken
        m.run(0x1000)
        self.assertEqual(m.regs[0] & 0xff, 1)
        self.assertIs(m.of, True)
        m = hip3.Machine(FakeImage(code), {})
        m.regs[0] = 1  # OF=0: jno taken, mov skipped
        m.run(0x1000)
        self.assertEqual(m.regs[0], 2)
        self.assertIs(m.of, False)

    def test_hip3_byte_shl_then_jno(self):
        # shl al, 1 ; jno +2 ; mov eax, 1 ; ret   (jno skips the mov)
        code = b"\xc0\xe0\x01\x71\x05\xb8\x01\x00\x00\x00\xc3"
        m = hip3.Machine(FakeImage(code), {})
        m.regs[0] = 0x40  # result 0x80, CF=0, OF=1: jno not taken
        m.run(0x1000)
        self.assertEqual(m.regs[0] & 0xff, 1)
        self.assertIs(m.of, True)
        m = hip3.Machine(FakeImage(code), {})
        m.regs[0] = 0x01  # result 0x02, CF=0, OF=0: jno taken
        m.run(0x1000)
        self.assertEqual(m.regs[0] & 0xff, 0x02)
        self.assertIs(m.of, False)


if __name__ == "__main__":
    unittest.main()
