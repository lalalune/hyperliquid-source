#!/usr/bin/env python3
"""PUSH imm (68/6A) in two #115 tools.

Both interpreters decode and execute PUSH r (50+rd) and POP r
(58+rd), but the immediate forms fell through to "unsupported
opcode 0x68/0x6a" in both.  Per Intel SDM the imm8 (6A) and
imm32 (68) operands are sign-extended to the operand size
before being pushed; the 66h form pushes a 16-bit slot (68
then takes an imm16, 6A sign-extends its imm8 to 16 bits),
REX.W overrides 66h back to the 64-bit slot, and EFLAGS are
not affected.  F2/F3-prefixed forms stay unmodelled.
"""
import importlib.util, pathlib, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec); spec.loader.exec_module(module); return module
MODULES = [load("hash_quorum_state_wire_115"), load("hip3_limits_schema_codec_115")]
class Img:
    def __init__(self, code): self.code = code; self.cache = {}
    def read(self, va, n):
        off = va - 0x1000
        return (self.code + b"\x90" * 16)[off:off + n]
def run(module, hexcode, pop="58"):
    # push <imm>; pop rax/ax; ret -- ret also proves rsp balanced.
    code = bytes.fromhex(hexcode + pop) + b"\xc3"
    machine = module.Machine(Img(code), {})
    machine.regs[0] = 0x99aabbccddeeff00
    machine.zf = machine.cf = True
    machine.run(0x1000)
    return machine
class PushImmTest(unittest.TestCase):
    def test_sibling_push_reg_still_works(self):
        for m in MODULES:
            self.assertEqual(run(m, "50").regs[0], 0x99aabbccddeeff00)
    def test_imm8_sign_extended_64(self):
        for m in MODULES:
            self.assertEqual(run(m, "6a7f").regs[0], 0x7f)
            self.assertEqual(run(m, "6aff").regs[0], 0xffffffffffffffff)
            self.assertEqual(run(m, "486aff").regs[0], 0xffffffffffffffff)
    def test_imm32_sign_extended_64(self):
        for m in MODULES:
            self.assertEqual(run(m, "6878563412").regs[0], 0x12345678)
            self.assertEqual(run(m, "6800000080").regs[0], 0xffffffff80000000)
            # REX.W overrides 66h: 64-bit slot, imm32 operand.
            self.assertEqual(run(m, "66486800000080").regs[0], 0xffffffff80000000)
    def test_opsize16_word_slot(self):
        for m in MODULES:
            # 66h push + 66h pop: only the low word of rax changes.
            self.assertEqual(run(m, "66680080", pop="6658").regs[0],
                             0x99aabbccddee8000)
            self.assertEqual(run(m, "666a80", pop="6658").regs[0],
                             0x99aabbccddeeff80)
            self.assertEqual(run(m, "666a7f", pop="6658").regs[0],
                             0x99aabbccddee007f)
    def test_flags_untouched_and_stack_balanced(self):
        for m in MODULES:
            machine = run(m, "6a00")
            self.assertEqual(machine.regs[0], 0)
            self.assertTrue(machine.zf and machine.cf)
            self.assertEqual(machine.regs[4], m.STACK_TOP)
    def test_prefixed_forms_still_rejected(self):
        for m in MODULES:
            for hexcode in ("f26800000080", "f36aff"):
                with self.assertRaises(m.Reject):
                    m.decode(Img(bytes.fromhex(hexcode)), 0x1000)
if __name__ == "__main__":
    unittest.main()
