"""PADDQ (66 0F D4) in the hash-signature-record and json-pretty interpreters.

Both tools run concrete node #115 bodies on the shared evaluator
(hash_signature_record_115: the hash signature tracker record bodies
0x27606d0/0x2760bc0; json_pretty_writers_115: the pretty-JSON writers
0x25bf330/0x25bf560/0x26077c0/0x26079d0/0x22ebc70), and neither decoded
66 0F D4, so any body reaching it died as "not modelled".  Intel
semantics: add the two 64-bit lanes with wraparound; EFLAGS are
untouched.  The 66h prefix is mandatory (unprefixed is MMX, F2/F3 are
#UD), F0/67 fail closed, and an unaligned m128 source faults with the
destination intact.
"""
import pathlib
import struct
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import decimal_scaled_u64 as core  # noqa: E402
import hash_signature_record_115 as record  # noqa: E402
import json_pretty_writers_115 as pretty  # noqa: E402

U64 = (1 << 64) - 1
DEST = struct.pack("<QQ", U64, 5)
SRC = struct.pack("<QQ", 2, U64 - 4)
EXPECT = struct.pack("<QQ", 1, 0)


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
    m = pretty.Emu(img, {}) if kind == "pretty" else record.Machine(img, {}, {})
    m.pc = 0x1000
    m.xmm[1], m.xmm[2] = DEST, SRC
    m.flags = [True, False, True, False, True]
    return m


class Paddq(unittest.TestCase):
    def both(self, code, check):
        for kind in ("pretty", "record"):
            with self.subTest(kind=kind):
                check(machine(kind, code))

    def test_register_form_wraps_each_lane(self):
        def check(m):
            m.step()
            self.assertEqual(m.xmm[1], EXPECT)
            self.assertEqual(m.xmm[2], SRC)
            self.assertEqual(m.flags, [True, False, True, False, True])
            self.assertEqual(m.pc, 0x1004)
        self.both(bytes([0x66, 0x0F, 0xD4, 0xCA]), check)  # paddq xmm1, xmm2

    def test_self_operand_doubles_each_lane(self):
        def check(m):
            m.step()
            self.assertEqual(m.xmm[1], struct.pack("<QQ", U64 - 1, 10))
        self.both(bytes([0x66, 0x0F, 0xD4, 0xC9]), check)  # paddq xmm1, xmm1

    def test_rex_r_and_b_extend_both_registers(self):
        def check(m):
            m.xmm[9], m.xmm[10] = DEST, SRC
            m.step()
            self.assertEqual(m.xmm[9], EXPECT)
            self.assertEqual(m.xmm[1], DEST)
        # 66 4D 0F D4 CA: REX.R|REX.B, paddq xmm9, xmm10
        self.both(bytes([0x66, 0x4D, 0x0F, 0xD4, 0xCA]), check)

    def test_aligned_memory_source(self):
        def check(m):
            m.set_reg(core.RAX, 0x2000)
            for i, b in enumerate(SRC):
                m.store(0x2000 + i, 1, b)
            m.step()
            self.assertEqual(m.xmm[1], EXPECT)
        self.both(bytes([0x66, 0x0F, 0xD4, 0x08]), check)  # paddq xmm1, [rax]

    def test_rex_b_memory_source_and_rex_r_dest(self):
        def check(m):
            m.xmm[9] = DEST
            m.set_reg(8, 0x2000)  # REX.B extends the ModRM base to r8
            for i, b in enumerate(SRC):
                m.store(0x2000 + i, 1, b)
            m.step()
            self.assertEqual(m.xmm[9], EXPECT)  # REX.R dest, full m128 fetch
            self.assertEqual(m.xmm[1], DEST)
            self.assertEqual(m.flags, [True, False, True, False, True])
        # 66 45 0F D4 08: REX.R|REX.B, paddq xmm9, [r8]
        self.both(bytes([0x66, 0x45, 0x0F, 0xD4, 0x08]), check)

    def test_unaligned_memory_source_faults_dest_intact(self):
        def check(m):
            m.set_reg(core.RAX, 0x2001)
            for i, b in enumerate(SRC):
                m.store(0x2001 + i, 1, b)
            with self.assertRaises(core.ToolError):
                m.step()
            self.assertEqual(m.xmm[1], DEST)
        self.both(bytes([0x66, 0x0F, 0xD4, 0x08]), check)

    def test_unknown_operands_stay_unknown(self):
        def check(m):
            m.xmm[2] = None
            m.step()
            self.assertIsNone(m.xmm[1])
        self.both(bytes([0x66, 0x0F, 0xD4, 0xCA]), check)

    def test_bad_prefixes_fail_closed(self):
        for code in (bytes([0x0F, 0xD4, 0xCA]),              # MMX form, not modelled
                     bytes([0xF2, 0x66, 0x0F, 0xD4, 0xCA]),  # F2 wins over 66: #UD
                     bytes([0x66, 0xF2, 0x0F, 0xD4, 0xCA]),  # either order: #UD
                     bytes([0xF3, 0x66, 0x0F, 0xD4, 0xCA]),  # F3 wins over 66: #UD
                     bytes([0x66, 0xF3, 0x0F, 0xD4, 0xCA]),  # either order: #UD
                     bytes([0xF0, 0x66, 0x0F, 0xD4, 0xCA]),  # lock: #UD
                     bytes([0x67, 0x66, 0x0F, 0xD4, 0xCA])):  # address-size: unmodelled
            def check(m):
                with self.assertRaises(core.ToolError):
                    m.step()
                self.assertEqual(m.xmm[1], DEST)
            self.both(code, check)


if __name__ == "__main__":
    unittest.main()
