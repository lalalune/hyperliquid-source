"""PUNPCKLBW (66 0F 60) in the json-pretty and hyperliquidity-seed interpreters.

Both tools run concrete node #115 bodies on the shared evaluator
(json_pretty_writers_115: the pretty-JSON writers 0x25bf330/0x25bf560/
0x26077c0/0x26079d0/0x22ebc70; hyperliquidity_seed_115: the seeding
check 0x38bc000), and neither decoded 66 0F 60, so any body reaching
it died as "not modelled".  Intel semantics: interleave the low eight
bytes of destination and source, destination byte first; the high
halves do not participate and EFLAGS are untouched.  The 66h prefix
is mandatory (unprefixed is MMX, F2/F3 are #UD), F0/67 fail closed,
and an unaligned m128 source faults with the destination intact.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import decimal_scaled_u64 as core  # noqa: E402
import hyperliquidity_seed_115 as seed  # noqa: E402
import json_pretty_writers_115 as pretty  # noqa: E402

DEST = bytes(range(16))
SRC = bytes(range(0xA0, 0xB0))
EXPECT = bytes(b for i in range(8) for b in (DEST[i], SRC[i]))


class Img:
    def __init__(self, code):
        self.data = bytearray(0x3000)
        self.data[0x1000:0x1000 + len(code)] = code
        self.slots = {pretty.SLOT_ESC: 0, pretty.SLOT_HEX: 0}

    def fetch(self, va):
        return core.decode(self.data, va, va)

    def read_only(self, va):
        return None


def machine(kind, code):
    img = Img(code)
    m = pretty.Emu(img, {}) if kind == "pretty" else seed.Machine(img)
    m.pc = 0x1000
    m.xmm[1], m.xmm[2] = DEST, SRC
    m.flags = [True, False, True, False, True]
    return m


class Punpcklbw(unittest.TestCase):
    def both(self, code, check):
        for kind in ("pretty", "seed"):
            with self.subTest(kind=kind):
                check(machine(kind, code))

    def test_register_form_interleaves_low_bytes(self):
        def check(m):
            m.step()
            self.assertEqual(m.xmm[1], EXPECT)
            self.assertEqual(m.xmm[2], SRC)
            self.assertEqual(m.flags, [True, False, True, False, True])
            self.assertEqual(m.pc, 0x1004)
        self.both(bytes([0x66, 0x0F, 0x60, 0xCA]), check)  # punpcklbw xmm1, xmm2

    def test_self_operand_duplicates_each_low_byte(self):
        def check(m):
            m.step()
            self.assertEqual(m.xmm[1], bytes(b for i in range(8) for b in (i, i)))
        self.both(bytes([0x66, 0x0F, 0x60, 0xC9]), check)  # punpcklbw xmm1, xmm1

    def test_rex_r_and_b_extend_both_registers(self):
        def check(m):
            m.xmm[9], m.xmm[10] = DEST, SRC
            m.step()
            self.assertEqual(m.xmm[9], EXPECT)
            self.assertEqual(m.xmm[1], DEST)
        # 66 4D 0F 60 CA: REX.R|REX.B, punpcklbw xmm9, xmm10
        self.both(bytes([0x66, 0x4D, 0x0F, 0x60, 0xCA]), check)

    def test_aligned_memory_source(self):
        def check(m):
            m.set_reg(core.RAX, 0x2000)
            for i, b in enumerate(SRC):
                m.store(0x2000 + i, 1, b)
            m.step()
            self.assertEqual(m.xmm[1], EXPECT)
        self.both(bytes([0x66, 0x0F, 0x60, 0x08]), check)  # punpcklbw xmm1, [rax]

    def test_unaligned_memory_source_faults_dest_intact(self):
        def check(m):
            m.set_reg(core.RAX, 0x2001)
            for i, b in enumerate(SRC):
                m.store(0x2001 + i, 1, b)
            with self.assertRaises(core.ToolError):
                m.step()
            self.assertEqual(m.xmm[1], DEST)
        self.both(bytes([0x66, 0x0F, 0x60, 0x08]), check)

    def test_unknown_operands_stay_unknown(self):
        def check(m):
            m.xmm[2] = None
            m.step()
            self.assertIsNone(m.xmm[1])
        self.both(bytes([0x66, 0x0F, 0x60, 0xCA]), check)

    def test_bad_prefixes_fail_closed(self):
        for code in (bytes([0x0F, 0x60, 0xCA]),              # MMX form, not modelled
                     bytes([0xF2, 0x66, 0x0F, 0x60, 0xCA]),  # F2 wins over 66: #UD
                     bytes([0x66, 0xF3, 0x0F, 0x60, 0xCA]),  # F3 wins over 66: #UD
                     bytes([0xF0, 0x66, 0x0F, 0x60, 0xCA]),  # lock: #UD
                     bytes([0x67, 0x66, 0x0F, 0x60, 0xCA])):  # address-size: unmodelled
            def check(m):
                with self.assertRaises(core.ToolError):
                    m.step()
                self.assertEqual(m.xmm[1], DEST)
            self.both(code, check)


if __name__ == "__main__":
    unittest.main()
