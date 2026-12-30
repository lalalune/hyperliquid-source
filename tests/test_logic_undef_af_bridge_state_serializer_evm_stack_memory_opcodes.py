"""AF must be poisoned after AND/OR/XOR/TEST (Intel SDM: AF undefined).

bridge_state_serializer_115.Machine (setflags-based) and
evm_stack_memory_opcodes_115.Machine (flags_*-based) inherit evaluators
that track ZF/SF/CF/OF(/PF) but no AF, so a stale/uninitialised AF would
survive a logic/test instruction.  Add/adc must define the bit-3 carry
and sub/cmp/sbb the bit-3 borrow, including carry-in.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_state_serializer_115 as bridge  # noqa: E402
import evm_stack_memory_opcodes_115 as evm  # noqa: E402


class BridgeAfTest(unittest.TestCase):
    def machine(self):
        return bridge.Machine(None, {})

    def test_af_initialised_and_poisoned_by_logic(self):
        m = self.machine()
        self.assertIs(m.af, False)
        m.setflags(0x0F, 1, af=True)          # add-like: AF defined
        self.assertIs(m.af, True)
        m.setflags(0x00, 1)                   # xor/test-like: undefined
        self.assertIsNone(m.af)
        self.assertTrue(m.zf)
        self.assertFalse(m.cf)

    def test_af_defined_value_kept(self):
        m = self.machine()
        m.setflags(0x10, 1, af=False)
        self.assertIs(m.af, False)

    def run_code(self, code, eax=0, af=False, cf=False):
        class Img:
            cache = {}
            def read(self, va, n):
                return (code + b"\x00" * 16)[va - 0x1000:va - 0x1000 + n]
        m = bridge.Machine(Img(), {})
        m.regs[0] = eax
        m.af = af
        m.cf = cf
        m.run(0x1000)
        return m

    def test_imul_poisons_af(self):
        # mov eax,0xF; add eax,1 (defines AF); imul eax,eax,3; ret
        # AF is undefined after IMUL, so it must not stay defined.
        m = self.run_code(bytes.fromhex("b80f00000083c0016bc003c3"))
        self.assertIsNone(m.af)

    def test_inc_dec_define_af_preserving_cf(self):
        # inc eax; ret -- bit-3 carry defines AF, CF preserved.
        m = self.run_code(bytes.fromhex("ffc0c3"), eax=0x0F, af=None, cf=True)
        self.assertIs(m.af, True)
        self.assertIs(m.cf, True)
        m = self.run_code(bytes.fromhex("ffc0c3"), eax=0x0E, af=None, cf=True)
        self.assertIs(m.af, False)
        # dec eax; ret -- bit-3 borrow defines AF, CF preserved.
        m = self.run_code(bytes.fromhex("ffc8c3"), eax=0x10, af=None, cf=True)
        self.assertIs(m.af, True)
        self.assertIs(m.cf, True)


class EvmAfTest(unittest.TestCase):
    def machine(self):
        return evm.Machine(None)

    def test_af_initialised_and_poisoned_by_logic(self):
        m = self.machine()
        self.assertIs(m.af, False)
        m.flags_add(0x0F, 0x01, 8)
        self.assertIs(m.af, True)
        m.flags_logic(0, 8)                   # and/or/xor/test result
        self.assertIsNone(m.af)
        self.assertTrue(m.zf)
        self.assertFalse(m.cf)

    def test_add_sub_define_af(self):
        m = self.machine()
        m.flags_add(0x01, 0x01, 8)
        self.assertIs(m.af, False)
        m.flags_sub(0x10, 0x01, 8)            # bit-3 borrow
        self.assertIs(m.af, True)
        m.flags_sub(0x11, 0x01, 8)
        self.assertIs(m.af, False)

    def test_adc_sbb_carry_in_and_undefined_cf(self):
        m = self.machine()
        m.cf = True
        m.flags_adc(0x0F, 0x00, 8)            # carry-in makes bit-3 carry
        self.assertIs(m.af, True)
        m.cf = True
        m.flags_sbb(0x10, 0x0F, 8)            # borrow incl. carry-in
        self.assertIs(m.af, True)
        m.cf = None
        with self.assertRaises(evm.ToolError):
            m.flags_adc(0, 0, 8)
        self.assertIsNone(m.af)
        m.cf = None
        with self.assertRaises(evm.ToolError):
            m.flags_sbb(0, 0, 8)
        self.assertIsNone(m.af)


    def test_bt_poisons_af(self):
        # BT defines CF only; AF is undefined, so it must be poisoned.
        m = self.machine()
        m.af = True
        m.fetch = lambda va: {"op": 0x0FA3, "size": 32, "reg": 1,
                              "rm": ("r", 0), "len": 3}
        m.reg = lambda reg, size, f: 1
        m.get = lambda rm, size, f, va: 0b10
        m.step(0)
        self.assertIs(m.cf, True)
        self.assertIsNone(m.af)


if __name__ == "__main__":
    unittest.main()
