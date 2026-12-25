#!/usr/bin/env python3
"""Regression tests for node #115 evaluator defects in two action tools.

action_prior_key_wrapper_115:
- LEA with mod=3 (8D C0) is #UD; it decoded and then crashed unpacking the
  register operand as a memory tuple in addr() instead of raising Fail.
- Without REX, byte register fields 4-7 name AH/CH/DH/BH, not
  SPL/BPL/SIL/DIL; 88/80/C6/0F B6/0F 9x silently used the low byte.
- 66h push/pop moved an 8-byte slot instead of a 2-byte one, and pop r16
  clobbered the upper 48 bits of the destination.
- A zero-count 32-bit shift (C1 E0 00) wrote the destination back at operand
  width, zero-extending the upper half it must leave untouched.
- MOVAPS/MOVAPD (0F 28/29) and MOVDQA (66 0F 6F/7F) performed unaligned
  memory accesses instead of refusing; MOVUPS/MOVDQU must stay unaligned-ok.

action_tag_serialize_115:
- Every disp8/imm8 field was zero-extended: [rsp-8], [rsi-8], slot-imm at
  rsp-8, add rsi,-1, add rsp,-8 (frame) and narrow loads at [rsi-8] all
  decoded with +248/+255 instead of the sign-extended value.
- MOV ECX, imm32 (B9 FF FF FF FF) decoded the immediate as -1; a 32-bit
  register write zero-extends, so the value is 0xffffffff.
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


prior = load("action_prior_key_wrapper_115")
tag = load("action_tag_serialize_115")
ENTRY = 0x400000


class StubCode:
    def __init__(self, code):
        self.code = bytes(code)

    def byte_at(self, va):
        return self.code[va - ENTRY]


def machine(hexcode, regs=None):
    m = prior.Machine.__new__(prior.Machine)
    m.code, m.stubs = StubCode(bytes.fromhex(hexcode)), {}
    m.r = [0] * 16
    m.x = [0] * 16
    m.f = dict(z=0, s=0, c=0, o=0)
    m.m = {}
    m.rip = ENTRY
    m.steps = 0
    m.fields = set()
    m.jcc = set()
    for i, v in (regs or {}).items():
        m.r[i] = v
    return m


class PriorKeyWrapper(unittest.TestCase):
    def test_lea_mod3_refused_memory_lea_ok(self):
        with self.assertRaises(prior.Fail):
            machine("8dc0").step()
        m = machine("488d042500100000")  # lea rax, [0x1000]
        m.step()
        self.assertEqual(m.r[0], 0x1000)

    def test_high_byte_registers_refused(self):
        for hexcode in ("88c4", "88e0", "80c401", "c6c401", "0fb6c4", "0f94c4"):
            with self.assertRaises(prior.Fail, msg=hexcode):
                machine(hexcode).step()

    def test_rex_and_low_byte_controls(self):
        m = machine("4088c4", {0: 0x5a})  # mov spl, al (REX present)
        m.step()
        self.assertEqual(m.r[4] & 0xff, 0x5a)
        m = machine("88c3", {0: 0x5a})  # mov bl, al
        m.step()
        self.assertEqual(m.r[3] & 0xff, 0x5a)

    def test_push_pop_r16_two_byte_slot(self):
        m = machine("6650", {0: 0x1122334455667788, 4: 0x8000})  # push ax
        m.step()
        self.assertEqual(m.r[4], 0x7FFE)
        self.assertEqual(m.rd(0x7FFE, 2), 0x7788)
        m = machine("6658", {0: 0x1122334455667788, 4: 0x8000})  # pop ax
        m.wr(0x8000, 2, 0xBEEF)
        m.step()
        self.assertEqual(m.r[4], 0x8002)
        self.assertEqual(m.r[0], 0x112233445566BEEF)

    def test_push_pop_sp_r16(self):
        m = machine("6654", {4: 0x8000})  # push sp: pre-decrement value
        m.step()
        self.assertEqual(m.r[4], 0x7FFE)
        self.assertEqual(m.rd(0x7FFE, 2), 0x8000)
        m = machine("665c", {4: 0x100008000})  # pop sp
        m.wr(0x100008000, 2, 0x1234)
        m.step()
        self.assertEqual(m.r[4], 0x100001234)

    def test_push_r64_control(self):
        m = machine("50", {0: 0x1122334455667788, 4: 0x8000})
        m.step()
        self.assertEqual(m.r[4], 0x7FF8)
        self.assertEqual(m.rd(0x7FF8, 8), 0x1122334455667788)

    def test_shift_zero_count_leaves_destination(self):
        m = machine("c1e000", {0: 0xDEADBEEF12345678})  # shl eax, 0
        m.f = dict(z=1, s=1, c=1, o=1)
        m.step()
        self.assertEqual(m.r[0], 0xDEADBEEF12345678)
        self.assertEqual(m.f, dict(z=1, s=1, c=1, o=1))
        m = machine("c1e001", {0: 0xDEADBEEF12345678})  # shl eax, 1
        m.step()
        self.assertEqual(m.r[0], 0x2468ACF0)

    def test_aligned_sse_unaligned_refused(self):
        for hexcode in ("0f2800", "0f2900", "660f6f00", "660f7f00"):
            with self.assertRaises(prior.Fail, msg=hexcode):
                machine(hexcode, {0: 0x1001}).step()

    def test_unaligned_sse_and_aligned_controls(self):
        for hexcode in ("0f1000", "f30f6f00"):  # movups / movdqu
            machine(hexcode, {0: 0x1001}).step()
        machine("0f2800", {0: 0x1000}).step()  # movaps, aligned


class ActionTagSerialize(unittest.TestCase):
    def test_disp8_sign_extended(self):
        self.assertEqual(tag.modrm(bytes.fromhex("48894424f8"), ENTRY),
                         (5, ("slot", -8, "rax")))
        self.assertEqual(tag.modrm(bytes.fromhex("488b46f8"), ENTRY),
                         (4, ("load", "rsi", "u64", -8, "rax")))
        self.assertEqual(tag.modrm(bytes.fromhex("4889442408"), ENTRY),
                         (5, ("slot", 8, "rax")))

    def test_imm8_and_disp8_in_step(self):
        self.assertEqual(tag.step(bytes.fromhex("48c74424f801000000"), ENTRY),
                         (9, ("slotimm", -8, 1)))
        self.assertEqual(tag.step(bytes.fromhex("4883c6ff"), ENTRY),
                         (4, ("add", "rsi", -1)))
        self.assertEqual(tag.step(bytes.fromhex("4883c7ff"), ENTRY),
                         (4, ("add", "rdi", -1)))
        self.assertEqual(tag.step(bytes.fromhex("4883c4f8"), ENTRY),
                         (4, ("frame", -8)))
        self.assertEqual(tag.step(bytes.fromhex("4883c408"), ENTRY),
                         (4, ("frame", 8)))

    def test_narrow_load_disp8(self):
        self.assertEqual(tag.step(bytes.fromhex("8b76f8"), ENTRY),
                         (3, ("load", "rsi", "u32", -8, "rsi")))
        self.assertEqual(tag.step(bytes.fromhex("0fb67ff8"), ENTRY),
                         (4, ("load", "rdi", "u8", -8, "rdi")))

    def test_mov_ecx_imm32_zero_extends(self):
        self.assertEqual(tag.step(bytes.fromhex("b9ffffffff"), ENTRY),
                         (5, ("set", "rcx", ("imm", 0xFFFFFFFF))))
        self.assertEqual(tag.step(bytes.fromhex("ba05000000"), ENTRY),
                         (5, ("set", "rdx", ("imm", 5))))


if __name__ == "__main__":
    unittest.main()
