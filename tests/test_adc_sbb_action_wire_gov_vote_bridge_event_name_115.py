import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_gov_vote_codec_115 as gov  # noqa: E402
import bridge_event_name_codec_115 as bridge  # noqa: E402

VA = 0x1000
MODULES = (gov, bridge)


class Image:
    def __init__(self, code):
        self.code = code.ljust(32, b"\x90")
        self.cache = {}

    def read(self, va, n):
        return self.code[va - VA:va - VA + n]


def decode(mod, code):
    return mod.decode(Image(code), VA)


def run(mod, code, cf=False, regs=None):
    emu = mod.Machine(Image(code + b"\xc3"), {})
    for reg, value in (regs or {}).items():
        emu.regs[reg] = value
    emu.cf = cf
    emu.run(VA)
    return emu


class AdcSbbTests(unittest.TestCase):
    def test_decode_all_forms(self):
        cases = [
            ("10c8", "adc", 1, 2), ("11c8", "adc", 4, 2),
            ("12c8", "adc", 1, 2), ("13c8", "adc", 4, 2),
            ("18c8", "sbb", 1, 2), ("19c8", "sbb", 4, 2),
            ("1ac8", "sbb", 1, 2), ("1bc8", "sbb", 4, 2),
            ("4811c8", "adc", 8, 3), ("6611c8", "adc", 2, 3),
            ("80d001", "adc", 1, 3), ("81d001000000", "adc", 4, 6),
            ("83d0ff", "adc", 4, 3), ("83d801", "sbb", 4, 3),
            ("1401", "adc", 1, 2), ("1501000000", "adc", 4, 5),
            ("1c01", "sbb", 1, 2), ("1d01000000", "sbb", 4, 5),
            ("01c8", "add", 4, 2), ("29c8", "sub", 4, 2),
        ]
        for mod in MODULES:
            for code, op, size, length in cases:
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.size, row.length),
                                 (op, size, length), (mod.__name__, code))

    def test_adc_consumes_carry_and_sets_flags(self):
        for mod in MODULES:
            # adc %ecx,%eax with CF: 0xffffffff + 0 + 1 wraps to 0.
            emu = run(mod, bytes.fromhex("11c8"), cf=True,
                      regs={0: 0xFFFFFFFF, 1: 0})
            self.assertEqual(emu.regs[0], 0)
            self.assertTrue(emu.cf and emu.zf)
            self.assertFalse(emu.sf or emu.of)
            # Same without CF is a plain add of zero.
            emu = run(mod, bytes.fromhex("11c8"), cf=False,
                      regs={0: 0xFFFFFFFF, 1: 0})
            self.assertEqual(emu.regs[0], 0xFFFFFFFF)
            self.assertFalse(emu.cf or emu.zf)
            self.assertTrue(emu.sf)
            # adc $1,%eax (83 /2) with CF overflows signed range.
            emu = run(mod, bytes.fromhex("83d001"), cf=True,
                      regs={0: 0x7FFFFFFE})
            self.assertEqual(emu.regs[0], 0x80000000)
            self.assertTrue(emu.of and emu.sf)
            self.assertFalse(emu.cf or emu.zf)

    def test_sbb_consumes_borrow_and_sets_flags(self):
        for mod in MODULES:
            # sbb %ecx,%eax with CF: 0 - 0 - 1 borrows.
            emu = run(mod, bytes.fromhex("19c8"), cf=True,
                      regs={0: 0, 1: 0})
            self.assertEqual(emu.regs[0], 0xFFFFFFFF)
            self.assertTrue(emu.cf and emu.sf)
            self.assertFalse(emu.zf or emu.of)
            # sbb $1,%eax (83 /3) with CF: INT_MIN - 1 - 1 overflows.
            emu = run(mod, bytes.fromhex("83d801"), cf=True,
                      regs={0: 0x80000000})
            self.assertEqual(emu.regs[0], 0x7FFFFFFE)
            self.assertTrue(emu.of)
            self.assertFalse(emu.cf or emu.zf or emu.sf)
            # Accumulator form sbb $1,%eax without borrow.
            emu = run(mod, bytes.fromhex("1d01000000"), cf=False,
                      regs={0: 5})
            self.assertEqual(emu.regs[0], 4)
            self.assertFalse(emu.cf)

    def test_byte_and_wide_forms_preserve_or_extend(self):
        for mod in MODULES:
            # adc %cl,%al with CF preserves bits above AL.
            emu = run(mod, bytes.fromhex("10c8"), cf=True,
                      regs={0: 0x123456789ABCDEFF, 1: 0})
            self.assertEqual(emu.regs[0], 0x123456789ABCDE00)
            self.assertTrue(emu.cf and emu.zf)
            # adc $1,%al with CF.
            emu = run(mod, bytes.fromhex("1401"), cf=True,
                      regs={0: 0xFF})
            self.assertEqual(emu.regs[0], 0x01)
            self.assertTrue(emu.cf)
            # 64-bit adc %rcx,%rax with CF.
            emu = run(mod, bytes.fromhex("4811c8"), cf=True,
                      regs={0: (1 << 64) - 1, 1: 0})
            self.assertEqual(emu.regs[0], 0)
            self.assertTrue(emu.cf and emu.zf)
            # High-byte register without REX stays refused, as for 88h.
            with self.assertRaises(mod.Reject):
                decode(mod, bytes.fromhex("10e0"))  # adc %ah,%al


if __name__ == "__main__":
    unittest.main()
