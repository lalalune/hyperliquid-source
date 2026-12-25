#!/usr/bin/env python3
"""ADC/SBB (and the rest of the ALU family) in the #115 interpreters.

Neither action_router_115 nor action_wire_typed_data_115 decoded ADC or
SBB in any encoding (11/13, 19/1b, group1 81/83 /2-/3, accumulator
15/1d), although both model CF -- the flag ADC/SBB exist to consume.
action_router also lacked the or/and/xor/sub/cmp/test register forms
and every accumulator-imm32 form except sub/cmp.  ADC adds the
incoming CF, SBB subtracts it as borrow; both set CF/ZF from the
result, and logic ops clear CF.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for name, attrs in (("elf_index", {"sections": lambda blob: []}),
                    ("fde_extents", {"fde_extents": lambda blob: (None, []),
                                     "eh_frame_records": lambda blob, secs: []})):
    stub = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(stub, key, value)
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ROUTER = load("action_router_115")
TYPED = load("action_wire_typed_data_115")
M64 = (1 << 64) - 1
MEM = 0x200000


class FakeImage:
    def __init__(self, base, code):
        self.base = base
        self.code = code
        self.got = []

    def byte(self, va):
        return self.code[va - self.base]

    def read(self, va, n):
        return self.code[va - self.base:va - self.base + n].ljust(n, b"\x90")


def run_router(code, regs, cf, mem=None):
    emu = ROUTER.Emu(FakeImage(0, b""), 0, 0, [], (0x100000, 0x110000, 0x120000, 0x130000))
    emu.img = FakeImage(emu.rip, code)
    for reg, value in regs.items():
        emu.r[reg] = value
    if mem:
        emu.w64(MEM, mem)
    emu.cf = cf
    start = emu.rip
    emu.step()
    return emu.r, bool(emu.cf), bool(emu.zf), emu.rn(MEM, 8) if mem is not None else None, emu.rip - start


def run_typed(code, regs, cf, mem=None):
    machine = TYPED.Machine(FakeImage(0x400000, code), 0)
    for reg, value in regs.items():
        machine.regs[reg] = value
    if mem is not None:
        machine.write(MEM, 8, mem)
    machine.cf = int(cf)
    nxt = machine.step(0x400000)
    return (machine.regs, bool(machine.cf), bool(machine.zf),
            machine.read_int(MEM, 8) if mem is not None else None, nxt - 0x400000)


RUNNERS = (run_router, run_typed)


class AdcSbb(unittest.TestCase):
    def check(self, code_hex, regs, cf, want_regs, want_cf, want_zf, mem=None, want_mem=None):
        code = bytes.fromhex(code_hex)
        for run in RUNNERS:
            got_regs, got_cf, got_zf, got_mem, length = run(code, regs, cf, mem)
            for reg, value in want_regs.items():
                self.assertEqual(got_regs[reg], value, (run.__name__, code_hex, reg))
            self.assertEqual((got_cf, got_zf), (want_cf, want_zf), (run.__name__, code_hex))
            if want_mem is not None:
                self.assertEqual(got_mem, want_mem, (run.__name__, code_hex))
            self.assertEqual(length, len(code), (run.__name__, code_hex))

    def test_adc_sbb_register_forms(self):
        # 48 11 c8: adc rax, rcx -- carry-in wraps max to 0, CF stays set
        self.check("4811c8", {0: M64, 1: 0}, True, {0: 0}, True, True)
        # 48 13 c8: adc rcx, rax -- no carry-in
        self.check("4813c8", {0: 5, 1: 7}, False, {1: 12}, False, False)
        # 48 19 c8: sbb rax, rcx -- borrow from 0
        self.check("4819c8", {0: 0, 1: 0}, True, {0: M64}, True, False)
        # 48 1b c8: sbb rcx, rax -- borrow makes equal operands -1
        self.check("481bc8", {0: 9, 1: 9}, True, {1: M64}, True, False)
        # 11 c8: adc eax, ecx -- 32-bit wrap zero-extends into rax
        self.check("11c8", {0: M64, 1: 0}, True, {0: 0}, True, True)

    def test_adc_sbb_memory_and_group1(self):
        # 48 11 08: adc [rax], rcx
        self.check("481108", {0: MEM, 1: 0}, True, {}, True, True, mem=M64, want_mem=0)
        # 48 83 d0 00: adc rax, 0 ; 48 83 d8 00: sbb rax, 0
        self.check("4883d000", {0: M64}, True, {0: 0}, True, True)
        self.check("4883d800", {0: 0}, True, {0: M64}, True, False)
        # 48 81 d0 ffffffff: adc rax, -1 (imm32 sign-extended)
        self.check("4881d0ffffffff", {0: 1}, False, {0: 0}, True, True)
        # 48 83 d8 ff: sbb rax, -1 with borrow: result 0, unsigned borrow out
        self.check("4883d8ff", {0: 0}, True, {0: 0}, True, True)

    def test_accumulator_forms_and_controls(self):
        # 48 15 01000000: adc rax, 1 ; 48 1d 00000000: sbb rax, 0
        self.check("481501000000", {0: M64 - 1}, True, {0: 0}, True, True)
        self.check("481d00000000", {0: 0}, True, {0: M64}, True, False)
        # 48 3d 05000000: cmp rax, 5 writes nothing
        self.check("483d05000000", {0: 5}, True, {0: 5}, False, True)
        # 48 09 c8: or rax, rcx clears CF; 48 85 c8: test rax, rcx
        self.check("4809c8", {0: 0x10, 1: 0x01}, True, {0: 0x11}, False, False)
        self.check("4885c8", {0: 0x10, 1: 0x01}, True, {0: 0x10}, False, True)
        # 48 83 c8 0f: or rax, 15 ; 48 83 f0 ff: xor rax, -1
        self.check("4883c80f", {0: 0x10}, True, {0: 0x1f}, False, False)
        self.check("4883f0ff", {0: 0}, True, {0: M64}, False, False)


if __name__ == "__main__":
    unittest.main()
