#!/usr/bin/env python3
"""66h + B8-BF is mov r16, imm16 in both #115 decoders (node #115)."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import action_wire_gov_vote_codec_115 as gov  # noqa: E402
import action_wire_vote_weight_writer_115 as vote  # noqa: E402

BASE = 0x1000


class FakeImage:
    def __init__(self, code):
        self.code = code + b"\xcc" * 32
        self.cache = {}

    def read(self, va, n):
        return self.code[va - BASE:va - BASE + n]


def run(mod, code, preset):
    image = FakeImage(code)
    machine = mod.Machine(image, {})
    for reg, value in preset.items():
        machine.regs[reg] = value
    machine.run(BASE)
    return machine


class MovR16Imm16Test(unittest.TestCase):
    def test_66_b8_is_mov_ax_imm16_and_preserves_upper_bits(self):
        # 66 b8 34 12 = mov ax, 0x1234 ; c3 = ret
        for mod in (gov, vote):
            with self.subTest(mod=mod.__name__):
                ins = mod.decode(FakeImage(bytes.fromhex("66b83412c3")), BASE)
                self.assertEqual((ins.op, ins.reg, ins.imm, ins.size, ins.length),
                                 ("movimm", 0, 0x1234, 2, 4))
                m = run(mod, bytes.fromhex("66b83412c3"),
                        {0: 0xAABBCCDD_EEFF0011})
                self.assertEqual(m.regs[0], 0xAABBCCDD_EEFF1234)

    def test_66_rexb_b9_is_mov_r9w_imm16(self):
        # 66 41 b9 78 56 = mov r9w, 0x5678 ; c3 = ret
        for mod in (gov, vote):
            with self.subTest(mod=mod.__name__):
                ins = mod.decode(FakeImage(bytes.fromhex("6641b97856c3")), BASE)
                self.assertEqual((ins.reg, ins.imm, ins.size, ins.length),
                                 (9, 0x5678, 2, 5))
                m = run(mod, bytes.fromhex("6641b97856c3"),
                        {9: 0x11111111_22223333})
                self.assertEqual(m.regs[9], 0x11111111_22225678)

    def test_without_66_widths_unchanged(self):
        for mod in (gov, vote):
            with self.subTest(mod=mod.__name__):
                # b8 imm32 zero-extends; 48 b8 / 66 48 b8 are imm64 (REX.W wins).
                m = run(mod, bytes.fromhex("b878563412c3"),
                        {0: 0xAABBCCDD_EEFF0011})
                self.assertEqual(m.regs[0], 0x12345678)
                for code in ("48b80102030405060708c3",
                             "6648b80102030405060708c3"):
                    ins = mod.decode(FakeImage(bytes.fromhex(code)), BASE)
                    self.assertEqual((ins.imm, ins.size),
                                     (0x0807060504030201, 8))
                    m = run(mod, bytes.fromhex(code), {})
                    self.assertEqual(m.regs[0], 0x0807060504030201)


if __name__ == "__main__":
    unittest.main()
