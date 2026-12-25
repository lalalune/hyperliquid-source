#!/usr/bin/env python3
"""AND register forms and ADC/SBB carry forms (#115).

Both emulators decoded the add/or/sub/xor/cmp register forms
(01/03, 09/0b, 29/2b, 31/33, 39/3b) but refused the AND forms
21/23, although group-1 AND immediates already executed.
dex_kind's GROUP1 table had sbb (/3) but no adc (/2) and
neither emulator decoded the 11/13 adc or 19/1b sbb register
forms; evm_tx_type_name also lacked adc/sbb in group 1 and in
its accumulator forms (15/1d).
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


DEX = load("dex_kind_state_codec_115")
EVM = load("evm_tx_type_name_codec_115")
VA = 0x1000


class FakeImage:
    """Minimal image: decode() over the byte string, no ELF sections."""

    def __init__(self, code):
        self.data = code.ljust(32, b"\x90")
        self.cache = {}

    def read(self, va, n):
        return self.data[va - VA:va - VA + n].ljust(n, b"\x90")


def run(module, hexbytes, eax=0, ecx=0, cf=False):
    machine = module.Machine(FakeImage(bytes.fromhex(hexbytes) + b"\xc3"), {})
    machine.regs[0] = eax
    machine.regs[1] = ecx
    machine.cf = cf
    machine.run(VA)
    return machine


class AndRegisterForms(unittest.TestCase):
    def check_both(self, hexbytes, eax, ecx, want_eax, want_zf):
        for module in (DEX, EVM):
            machine = run(module, hexbytes, eax, ecx, cf=True)
            self.assertEqual(machine.regs[0], want_eax, (module.__name__, hexbytes))
            self.assertEqual(machine.zf, want_zf, (module.__name__, hexbytes))
            # AND clears CF (and OF where tracked).
            self.assertFalse(machine.cf, (module.__name__, hexbytes))

    def test_and_register_forms(self):
        # 23 c1 and eax, ecx; 21 c8 and eax, ecx (r/m form)
        for code in ("23c1", "21c8"):
            self.check_both(code, 0xFF0F, 0x0FF0, 0x0F00, False)
            self.check_both(code, 0xF0F0, 0x0F0F, 0, True)
        # 48 23 c1 and rax, rcx; 66 23 c1 and ax, cx preserves upper
        self.check_both("4823c1", 0xFFFFFFFFFFFFFFFF, 0x123456789ABCDEF0,
                        0x123456789ABCDEF0, False)
        self.check_both("6623c1", 0xAAAAAAAAAAAAFFFF, 0x12340FF0,
                        0xAAAAAAAAAAAA0FF0, False)


class CarryForms(unittest.TestCase):
    def check_both(self, hexbytes, eax, ecx, cf, want_eax, want_cf, want_zf=None):
        for module in (DEX, EVM):
            machine = run(module, hexbytes, eax, ecx, cf)
            self.assertEqual(machine.regs[0], want_eax, (module.__name__, hexbytes))
            self.assertEqual(machine.cf, want_cf, (module.__name__, hexbytes))
            if want_zf is not None:
                self.assertEqual(machine.zf, want_zf, (module.__name__, hexbytes))

    def test_adc_register_forms_consume_carry(self):
        # 13 c1 adc eax, ecx; 11 c8 adc eax, ecx (r/m form)
        for code in ("13c1", "11c8"):
            self.check_both(code, 0xFFFFFFFF, 0, True, 0, True, True)
            self.check_both(code, 0xFFFFFFFF, 0, False, 0xFFFFFFFF, False, False)
            self.check_both(code, 5, 7, True, 13, False, False)

    def test_sbb_register_forms_consume_borrow(self):
        # 1b c1 sbb eax, ecx; 19 c8 sbb eax, ecx (r/m form)
        for code in ("1bc1", "19c8"):
            self.check_both(code, 0, 0, True, 0xFFFFFFFF, True, False)
            self.check_both(code, 0, 0, False, 0, False, True)
            self.check_both(code, 10, 3, True, 6, False, False)

    def test_group1_adc_sbb_immediates(self):
        # 83 d0 00 adc eax, 0; 83 d8 00 sbb eax, 0
        self.check_both("83d000", 5, 0, True, 6, False)
        self.check_both("83d800", 5, 0, True, 4, False)
        # 81 d0 01000000 adc eax, 1 with carry in
        self.check_both("81d001000000", 0xFFFFFFFE, 0, True, 0, True, True)
        # 80 d0 00 adc al, 0: byte wrap preserves upper bits
        self.check_both("80d000", 0x123456FF, 0, True, 0x12345600, True, True)
        # 66 83 d0 00 adc ax, 0; 48 83 d0 00 adc rax, 0
        self.check_both("6683d000", 0x1234FFFF, 0, True, 0x12340000, True, True)
        self.check_both("4883d000", 0xFFFFFFFFFFFFFFFF, 0, True, 0, True, True)
        self.check_both("4883d800", 0, 0, True, 0xFFFFFFFFFFFFFFFF, True, False)

    def test_evm_accumulator_adc_sbb(self):
        # 15 01000000 adc eax, 1; 1d 01000000 sbb eax, 1
        machine = run(EVM, "1501000000", eax=5, cf=True)
        self.assertEqual((machine.regs[0], machine.cf), (7, False))
        machine = run(EVM, "1d01000000", eax=5, cf=True)
        self.assertEqual((machine.regs[0], machine.cf), (3, False))

    def test_evm_adc_sbb_overflow_flag(self):
        machine = run(EVM, "13c1", eax=0x7FFFFFFF, ecx=0, cf=True)
        self.assertEqual(machine.regs[0], 0x80000000)
        self.assertTrue(machine.of and machine.sf and not machine.cf)
        machine = run(EVM, "1bc1", eax=0x80000000, ecx=0, cf=True)
        self.assertEqual(machine.regs[0], 0x7FFFFFFF)
        self.assertTrue(machine.of and not machine.sf and not machine.cf)
        machine = run(EVM, "23c1", eax=0x80000000, ecx=0xFFFFFFFF, cf=True)
        self.assertEqual(machine.regs[0], 0x80000000)
        self.assertTrue(machine.sf and not machine.of and not machine.cf)


if __name__ == "__main__":
    unittest.main()
