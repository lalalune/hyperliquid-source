#!/usr/bin/env python3
"""Regression tests for node #115 evaluator prefix defects in two tools.

hash_quorum_state_wire_115 and hip3_limits_schema_codec_115 share a
decoder template with two operand-size-prefix defects:

- PUSH/POP recorded size=2 whenever a 66h prefix was present, ignoring
  REX.W.  REX.W overrides 66h, so 66 48 50 / 66 48 59 are PUSH RAX /
  POP RCX with an 8-byte slot; the model moved 2 bytes and a pop left
  the destination's upper 48 bits untouched instead of loading them.
- Near branches ignored 66h: 66 E8 / 66 E9 / 66 0F 8x take a rel16
  operand, not rel32, so reading 4 immediate bytes misstated both the
  instruction length and the target.  66 FF /4 (JMP r/m16) and the
  66h FF /2 indirect call were likewise modelled as the 64-bit forms.
  These forms are now refused; the rel32 / r/m64 forms, including
  66 REX.W combinations where REX.W restores the 64-bit operand size,
  must keep decoding.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hash_quorum_state_wire_115"),
           load("hip3_limits_schema_codec_115")]
ENTRY = 0x400000
PATTERN = 0x1122334455667788


class FakeImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + b"\xcc" * (n - len(chunk))


def decode(module, hexcode):
    return module.decode(FakeImage(bytes.fromhex(hexcode)), ENTRY)


class RexWOpsize16(unittest.TestCase):
    def test_push_pop_rex_w_overrides_opsize16(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                ins = decode(module, "664850")  # push rax, not push ax
                self.assertEqual((ins.op, ins.reg, ins.size), ("push", 0, 8))
                ins = decode(module, "664859")  # pop rcx
                self.assertEqual((ins.op, ins.reg, ins.size), ("pop", 1, 8))
                # Controls: plain 66h is still the 2-byte r16 form,
                # and a bare push/pop is still 8 bytes.
                self.assertEqual(decode(module, "6650").size, 2)
                self.assertEqual(decode(module, "6659").size, 2)
                self.assertEqual(decode(module, "50").size, 8)

    def test_push_pop_rex_w_moves_full_slot(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                image = FakeImage(bytes.fromhex("664850664859c3"))
                machine = module.Machine(image, {})
                machine.regs[0] = PATTERN
                machine.regs[1] = 0xAAAAAAAAAAAAAAAA
                machine.run(ENTRY)
                self.assertEqual(machine.regs[1], PATTERN)
                # Control: 66h push ax / pop cx preserves upper bits.
                image = FakeImage(bytes.fromhex("66506659c3"))
                machine = module.Machine(image, {})
                machine.regs[0] = PATTERN
                machine.regs[1] = 0xAAAAAAAAAAAAAAAA
                machine.run(ENTRY)
                self.assertEqual(machine.regs[1], 0xAAAAAAAAAAAA7788)

    def test_opsize16_near_branch_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                for hexcode in ("66e800000000", "66e900000000",
                                "660f8400000000", "660f8500000000",
                                "66ffe0", "66ff1500000000"):
                    with self.assertRaises(module.Reject, msg=hexcode):
                        decode(module, hexcode)

    def test_near_branch_controls(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                ins = decode(module, "e800000000")  # call rel32
                self.assertEqual((ins.op, ins.length, ins.target),
                                 ("call", 5, ENTRY + 5))
                # REX.W restores the 64-bit operand size after 66h.
                ins = decode(module, "6648e800000000")
                self.assertEqual((ins.op, ins.length, ins.target),
                                 ("call", 7, ENTRY + 7))
                ins = decode(module, "0f8400000000")  # je rel32
                self.assertEqual((ins.op, ins.length), ("je", 6))
                ins = decode(module, "48ffe0")  # jmp rax
                self.assertEqual(ins.op, "jmp_reg")
                ins = decode(module, "6648ffe0")  # jmp rax (REX.W wins)
                self.assertEqual(ins.op, "jmp_reg")
                ins = decode(module, "ff1500000000")  # call [rip+0]
                self.assertEqual(ins.op, "call_ind")


if __name__ == "__main__":
    unittest.main()
