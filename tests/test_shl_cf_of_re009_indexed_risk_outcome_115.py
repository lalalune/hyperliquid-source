import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re009_indexed_artifact_content_115  # noqa: E402
import risk_outcome_kind_codec_115  # noqa: E402

MODULES = (re009_indexed_artifact_content_115, risk_outcome_kind_codec_115)


class ShlFlagTests(unittest.TestCase):
    def run_shl(self, module, value, count, size=4, flags=(False,) * 4):
        machine = module.Machine.__new__(module.Machine)
        machine.image = module.Image.__new__(module.Image)
        machine.inline = frozenset()
        machine.entered = []
        machine.stubs = {}
        machine.regs = {n: 0 for n in range(16)}
        machine.regs[0] = value
        machine.xmm = {n: 0 for n in range(16)}
        machine.mem = {}
        machine.zf, machine.cf, machine.sf, machine.of = flags
        machine.calls = []
        machine.trace = []
        machine.events = []
        seq = [
            module.Insn(va=0x1000, length=3, raw=b"\x00" * 3, op="shl",
                        w=size == 8, size=size, rm=("reg", 0), imm=count),
            module.Insn(va=0x1003, length=1, raw=b"\x00", op="ret",
                        w=False, size=8),
        ]
        original = module.decode
        module.decode = lambda image, va: seq.pop(0)
        try:
            machine.run(0x1000)
        finally:
            module.decode = original
        return machine

    def check(self, value, count, size, expected, flags=(False,) * 4):
        # expected = (result, cf, of)
        for module in MODULES:
            with self.subTest(module=module.__name__, value=value,
                              count=count, size=size):
                machine = self.run_shl(module, value, count, size, flags)
                self.assertEqual(machine.regs[0] & ((1 << (8 * size)) - 1),
                                 expected[0])
                self.assertEqual(machine.cf, expected[1])
                self.assertEqual(machine.of, expected[2])

    def test_count_one_of_is_msb_xor_cf(self):
        # 0x40000000 << 1 = 0x80000000: CF=0, OF=1
        self.check(0x40000000, 1, 4, (0x80000000, False, True))
        # 0xC0000000 << 1 = 0x80000000: CF=1, OF=0
        self.check(0xC0000000, 1, 4, (0x80000000, True, False))
        # 0x80000000 << 1 = 0: CF=1, OF=1
        self.check(0x80000000, 1, 4, (0, True, True))

    def test_count_zero_preserves_all_flags(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                machine = self.run_shl(module, 0x12345678, 0, 4,
                                       flags=(True, True, True, True))
                self.assertEqual((machine.zf, machine.cf, machine.sf,
                                  machine.of), (True, True, True, True))
                self.assertEqual(machine.regs[0], 0x12345678)
        # Count 32 masks to 0 at 32-bit width: flags preserved too.
        self.check(0x12345678, 32, 4, (0x12345678, True, True),
                   flags=(True, True, True, True))

    def test_byte_shift_beyond_width_clears_cf(self):
        # 0xFF << 9 (byte): result 0, last bit out is 0, no crash.
        self.check(0xFF, 9, 1, (0, False, False))
        self.check(0xFF, 8, 1, (0, True, False))

    def test_qword_count_mask_is_63(self):
        # Count 33 at 64-bit width is a real shift, not masked to 1.
        self.check(1, 33, 8, (1 << 33, False, False))
        self.check(0x4000000000000000, 1, 8,
                   (0x8000000000000000, False, True))


if __name__ == "__main__":
    unittest.main()
