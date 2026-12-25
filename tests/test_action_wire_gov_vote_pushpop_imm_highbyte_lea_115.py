#!/usr/bin/env python3
"""Regression tests for node #115 evaluator defects in the action-wire vote tools.

action_wire_gov_vote_codec_115 and action_wire_vote_weight_writer_115 share a
decoder/interpreter shape with these defects:
- 66h + REX.W on 81 / accumulator-imm / C7 forms decoded an imm16; REX.W wins
  over 66h, so the immediate is imm32 sign-extended (wrong length and value).
- Without REX, a byte r/m register field of 4-7 names AH/CH/DH/BH, not
  SPL/BPL/SIL/DIL; 88/80/C6/0F B6 (and 84/C0/0F 9x in the weight writer)
  silently used the low byte instead of refusing like the reg side already did.
- LEA with mod=3 (8D C0) is #UD; it decoded and then crashed unpacking the
  register operand as a memory tuple instead of raising Reject.
- PUSH rSP pushed the already-decremented rsp, POP rSP added 8 to the popped
  value, and 66h push/pop moved an 8-byte slot instead of a 2-byte one
  (POP r16 also clobbered the upper 48 bits).

action_wire_vote_weight_writer_115 additionally:
- CMOVcc/SETcc condition codes 0/1/12/13 (O/NO/L/GE) decoded but raised
  KeyError in cc(); parity codes 10/11 must refuse (PF is not modelled).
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


gov = load("action_wire_gov_vote_codec_115")
vote = load("action_wire_vote_weight_writer_115")
MODULES = (gov, vote)
ENTRY = 0x400000


class StubImage:
    def __init__(self, code):
        self.code = bytes(code)
        self.cache = {}

    def read(self, va, count):
        off = va - ENTRY
        return self.code[off:off + count].ljust(count, b"\x90")


def decode(mod, hexcode):
    return mod.decode(StubImage(bytes.fromhex(hexcode)), ENTRY)


def run(mod, hexcode, regs=None, flags=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.image = StubImage(bytes.fromhex(hexcode) + b"\xc3")
    machine.stubs = {}
    machine.regs = {n: 0 for n in range(16)}
    machine.regs.update(regs or {})
    machine.xmm = {n: 0 for n in range(16)}
    machine.mem = {}
    machine.zf = machine.cf = machine.sf = machine.of = machine.pf = False
    for name, value in (flags or {}).items():
        setattr(machine, name, value)
    machine.calls = []
    machine.trace = []
    if hasattr(mod, "STACK_TOP"):
        machine.stack_top = mod.STACK_TOP
    machine.run(ENTRY)
    return machine


class RexWImm32(unittest.TestCase):
    def test_66_rexw_81_imm32(self):
        for mod in MODULES:
            ins = decode(mod, "664881c0ffffffff")  # add rax, -1
            self.assertEqual((ins.length, ins.imm, ins.size), (8, -1, 8))
            machine = run(mod, "664881c0ffffffff", {0: 5})
            self.assertEqual(machine.regs[0], 4)

    def test_66_rexw_accumulator_and_c7_imm32(self):
        for mod in MODULES:
            ins = decode(mod, "664805ffffffff")  # add rax, -1
            self.assertEqual((ins.length, ins.imm), (7, -1))
            ins = decode(mod, "6648c7c0ffffffff")  # mov rax, -1
            self.assertEqual((ins.length, ins.imm), (8, (1 << 64) - 1))
            machine = run(mod, "6648c7c0ffffffff")
            self.assertEqual(machine.regs[0], (1 << 64) - 1)

    def test_66_only_still_imm16(self):
        for mod in MODULES:
            ins = decode(mod, "6681c0ffff")  # add ax, -1
            self.assertEqual((ins.length, ins.imm, ins.size), (5, -1, 2))
            ins = decode(mod, "66c7c0ffff")  # mov ax, -1
            self.assertEqual((ins.length, ins.imm), (5, 0xffff))


class HighByteRm(unittest.TestCase):
    def test_byte_rm_high_byte_refused(self):
        # 88 c4 mov ah, al / 80 c4 01 add ah, 1 / c6 c4 01 mov ah, 1 /
        # 0f b6 c4 movzx eax, ah
        for mod in MODULES:
            for code in ("88c4", "80c401", "c6c401", "0fb6c4"):
                with self.assertRaises(mod.Reject, msg=code):
                    decode(mod, code)

    def test_vote_extra_byte_forms_refused(self):
        # 84 c4 test ah, al / c0 e4 01 shl ah, 1 / 0f 94 c4 sete ah
        for code in ("84c4", "c0e401", "0f94c4"):
            with self.assertRaises(vote.Reject, msg=code):
                decode(vote, code)

    def test_rex_low_byte_still_decodes(self):
        for mod in MODULES:
            ins = decode(mod, "4088c4")  # mov spl, al
            self.assertEqual(ins.rm, ("reg", 4))
            ins = decode(mod, "400fb6c4")  # movzx eax, spl
            self.assertEqual(ins.rm, ("reg", 4))


class LeaRegister(unittest.TestCase):
    def test_lea_mod3_refused(self):
        for mod in MODULES:
            with self.assertRaises(mod.Reject):
                decode(mod, "8dc0")  # lea eax, eax (#UD)
            with self.assertRaises(mod.Reject):
                decode(mod, "488dc0")

    def test_lea_memory_still_decodes(self):
        for mod in MODULES:
            ins = decode(mod, "488d4008")  # lea rax, [rax+8]
            self.assertEqual(ins.op, "lea")


class PushPop(unittest.TestCase):
    def test_push_rsp_pushes_pre_decrement_value(self):
        for mod in MODULES:
            machine = run(mod, "5458")  # push rsp; pop rax
            self.assertEqual(machine.regs[0], mod.STACK_TOP - 8)

    def test_pop_rsp_discards_increment(self):
        for mod in MODULES:
            # The sentinel doubles as a stack address here, so it has to lie
            # inside scratch memory.
            old_sentinel = mod.RETURN_SENTINEL
            mod.RETURN_SENTINEL = 0x60000000
            # Stack slot holds RETURN_SENTINEL; pop rsp makes rsp the
            # sentinel, then ret reads the sentinel we plant there and
            # must land exactly on the (patched) stack top.
            machine = mod.Machine.__new__(mod.Machine)
            machine.image = StubImage(bytes.fromhex("5cc3"))
            machine.stubs = {}
            machine.regs = {n: 0 for n in range(16)}
            machine.xmm = {n: 0 for n in range(16)}
            machine.mem = {}
            machine.zf = machine.cf = machine.sf = machine.of = machine.pf = False
            machine.calls = []
            machine.trace = []
            machine.stack_top = mod.RETURN_SENTINEL + 8
            for k, b in enumerate(mod.RETURN_SENTINEL.to_bytes(8, "little")):
                machine.mem[mod.RETURN_SENTINEL + k] = b
            old_top = mod.STACK_TOP
            mod.STACK_TOP = mod.RETURN_SENTINEL + 8
            try:
                machine.run(ENTRY)
            finally:
                mod.STACK_TOP = old_top
                mod.RETURN_SENTINEL = old_sentinel
            self.assertEqual(machine.regs[4], 0x60000000 + 8)

    def test_push_pop_r16_two_byte_slot_preserves_upper(self):
        for mod in MODULES:
            # push ax; mov eax, 0; pop ax  -> only low 16 bits restored
            machine = run(mod, "6650b8000000006658",
                          {0: 0x1122334455667788})
            self.assertEqual(machine.regs[0], 0x7788)

    def test_push_pop_r64_unchanged(self):
        for mod in MODULES:
            machine = run(mod, "50b80000000058", {0: 0x1122334455667788})
            self.assertEqual(machine.regs[0], 0x1122334455667788)


class VoteShiftZeroAndCc(unittest.TestCase):
    def test_zero_count_shift_clears_upper_half(self):
        for code in ("c1e000", "c1c000", "c1e800"):  # shl/rol/shr eax, 0
            machine = run(vote, code, {0: 0x1_00000001}, {"cf": True})
            self.assertEqual(machine.regs[0], 1, code)
            self.assertTrue(machine.cf, code)

    def test_shift_one_still_zero_extends(self):
        machine = run(vote, "c1e001", {0: 0x1_00000001})
        self.assertEqual(machine.regs[0], 2)

    def test_cmov_o_no_l_ge(self):
        # 0f 40 c1 cmovo eax, ecx / 0f 41 / 0f 4c cmovl / 0f 4d cmovge
        machine = run(vote, "0f40c1", {0: 1, 1: 7}, {"of": True})
        self.assertEqual(machine.regs[0], 7)
        machine = run(vote, "0f41c1", {0: 1, 1: 7}, {"of": True})
        self.assertEqual(machine.regs[0], 1)
        machine = run(vote, "0f4cc1", {0: 1, 1: 7}, {"sf": True, "of": False})
        self.assertEqual(machine.regs[0], 7)
        machine = run(vote, "0f4dc1", {0: 1, 1: 7}, {"sf": True, "of": False})
        self.assertEqual(machine.regs[0], 1)

    def test_setcc_o_l_and_parity(self):
        machine = run(vote, "0f90c0", {0: 0x100}, {"of": True})  # seto al
        self.assertEqual(machine.regs[0], 0x101)
        machine = run(vote, "0f9cc0", {0: 0}, {"sf": False, "of": True})
        self.assertEqual(machine.regs[0], 1)  # setl al
        for code, want in (("0f4ac1", 7), ("0f4bc1", 1), ("0f9ac0", 1), ("0f9bc0", 0)):
            machine = run(vote, code, {0: 1, 1: 7}, {"pf": True})  # cmovp / cmovnp / setp / setnp
            self.assertEqual(machine.regs[0], want, code)


if __name__ == "__main__":
    unittest.main()
