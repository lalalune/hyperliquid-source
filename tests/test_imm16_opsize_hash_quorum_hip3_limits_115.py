import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hash_quorum_state_wire_115  # noqa: E402
import hip3_limits_schema_codec_115  # noqa: E402

MODULES = (hash_quorum_state_wire_115, hip3_limits_schema_codec_115)
ENTRY = 0x1000


class Image:
    def __init__(self, code):
        self.code = bytes(code) + b"\xcc" * 32
        self.cache = {}

    def read(self, va, n):
        return self.code[va - ENTRY:va - ENTRY + n]


def run(module, code, rax=0x1122334455667788):
    machine = module.Machine(Image(code), {})
    machine.regs[0] = rax
    machine.run(ENTRY)
    return machine


class Imm16OperandSizeTests(unittest.TestCase):
    def test_mov_ax_imm16_preserves_upper_bits(self):
        # 66 b8 34 12 c3: mov ax, 0x1234; ret
        for module in MODULES:
            ins = module.decode(Image(b"\x66\xb8\x34\x12\xc3"), ENTRY)
            self.assertEqual((ins.op, ins.length, ins.size, ins.imm),
                             ("movimm", 4, 2, 0x1234))
            machine = run(module, b"\x66\xb8\x34\x12\xc3")
            self.assertEqual(machine.regs[0], 0x1122334455661234)

    def test_group1_ax_imm16_length_and_value(self):
        # 66 81 c0 ff ff c3: add ax, -1; ret
        for module in MODULES:
            ins = module.decode(Image(b"\x66\x81\xc0\xff\xff\xc3"), ENTRY)
            self.assertEqual((ins.op, ins.length, ins.size, ins.imm),
                             ("add", 5, 2, -1))
            machine = run(module, b"\x66\x81\xc0\xff\xff\xc3",
                          rax=0x1122334455660001)
            self.assertEqual(machine.regs[0], 0x1122334455660000)
            self.assertTrue(machine.zf)

    def test_mov_rax_imm32_with_66_and_rex_w(self):
        # 66 48 c7 c0 ff ff ff ff c3: mov rax, -1 (66h ignored with REX.W)
        for module in MODULES:
            code = b"\x66\x48\xc7\xc0\xff\xff\xff\xff\xc3"
            ins = module.decode(Image(code), ENTRY)
            self.assertEqual((ins.op, ins.length, ins.size), ("mov", 8, 8))
            machine = run(module, code)
            self.assertEqual(machine.regs[0], 0xFFFFFFFFFFFFFFFF)

    def test_plain_forms_unchanged(self):
        for module in MODULES:
            # b8 78 56 34 12 c3: mov eax, 0x12345678; ret (zero-extends)
            machine = run(module, b"\xb8\x78\x56\x34\x12\xc3")
            self.assertEqual(machine.regs[0], 0x12345678)
            # 66 c7 c0 34 12 c3: mov ax, 0x1234; ret
            machine = run(module, b"\x66\xc7\xc0\x34\x12\xc3")
            self.assertEqual(machine.regs[0], 0x1122334455661234)


if __name__ == "__main__":
    unittest.main()
