import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_event_name_codec_115 as codec  # noqa: E402
import bridge_state_serializer_115 as state  # noqa: E402

VA = 0x1000
MODULES = (codec, state)
RAX, RBX = 0, 3


class Img:
    def __init__(self, code):
        self.code = code.ljust(64, b"\x90")
        self.cache = {}

    def read(self, va, n):
        return self.code[va - VA:va - VA + n]


def run(mod, code, rax=0, rbx=0, cf=False):
    machine = mod.Machine(Img(bytes.fromhex(code) + b"\xc3"), {})
    machine.regs[RAX] = rax
    machine.regs[RBX] = rbx
    machine.cf = cf
    machine.run(VA)
    return machine


class AdcSbbTests(unittest.TestCase):
    def test_decode_forms(self):
        # Encodings confirmed with gcc/objdump: adc %rbx,%rax=4811d8,
        # sbb %rbx,%rax=4819d8, adc %bl,%al=10d8, adc $1,%rax=4883d001,
        # adc $imm32,%eax=15..., adc $1,%al=1401; ADD/SUB siblings decode.
        forms = (("4811d8", "adc", 8, 3), ("4813d8", "adc", 8, 3),
                 ("4819d8", "sbb", 8, 3), ("481bd8", "sbb", 8, 3),
                 ("10d8", "adc", 1, 2), ("12d8", "adc", 1, 2),
                 ("18d8", "sbb", 1, 2), ("1ad8", "sbb", 1, 2),
                 ("4883d001", "adc", 8, 4), ("4883d801", "sbb", 8, 4),
                 ("801001", "adc", 1, 3), ("481501000000", "adc", 8, 6),
                 ("481d01000000", "sbb", 8, 6), ("1401", "adc", 1, 2),
                 ("1c01", "sbb", 1, 2), ("4801d8", "add", 8, 3),
                 ("4829d8", "sub", 8, 3))
        for mod in MODULES:
            for code, op, size, length in forms:
                row = mod.decode(Img(bytes.fromhex(code)), VA)
                self.assertEqual((row.op, row.size, row.length),
                                 (op, size, length), code)
            with self.assertRaises(mod.Reject):
                mod.decode(Img(bytes.fromhex("10e0")), VA)  # AH, no REX

    def test_execute_carry_and_borrow(self):
        for mod in MODULES:
            # adc rax,rbx with CF in: 0xffff... + 0 + 1 wraps to 0, CF/ZF set.
            m = run(mod, "4811d8", rax=(1 << 64) - 1, rbx=0, cf=True)
            self.assertEqual(m.regs[RAX], 0)
            self.assertTrue(m.cf and m.zf and not m.sf and not m.of)
            # Without CF the same operands do not wrap.
            m = run(mod, "4811d8", rax=(1 << 64) - 1, rbx=0, cf=False)
            self.assertEqual(m.regs[RAX], (1 << 64) - 1)
            self.assertFalse(m.cf)
            # adc byte: 0x7f + 0 + CF = 0x80, OF/SF set, upper bits kept.
            m = run(mod, "10d8", rax=0x1122334455667700 | 0x7F, rbx=0, cf=True)
            self.assertEqual(m.regs[RAX], 0x1122334455667780)
            self.assertTrue(m.of and m.sf and not m.cf)
            # sbb rax,rbx with borrow: 0 - 0 - 1 = -1, CF/SF set.
            m = run(mod, "4819d8", rax=0, rbx=0, cf=True)
            self.assertEqual(m.regs[RAX], (1 << 64) - 1)
            self.assertTrue(m.cf and m.sf and not m.zf and not m.of)
            # sbb imm group: 5 - 1 - borrow = 3.
            m = run(mod, "4883d801", rax=5, cf=True)
            self.assertEqual(m.regs[RAX], 3)
            self.assertFalse(m.cf)
            # adc accumulator imm8: 0xfe + 1 + CF wraps byte, CF/ZF set.
            m = run(mod, "1401", rax=0x100 | 0xFE, cf=True)
            self.assertEqual(m.regs[RAX], 0x100)
            self.assertTrue(m.cf and m.zf)


if __name__ == "__main__":
    unittest.main()
