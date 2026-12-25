"""Group-2/group-3, push-imm/ret-imm, byte-ALU and bt-family forms for
the send-to-evm JSON and vault-move evaluators (#115).

Both tools refused ror/rcl/rcr/sal and byte/CL group-2 forms, group-3
mul/imul/div/idiv/not (F6 decoded test only, F7 mul was 64-bit only),
the byte ALU/mov/xchg forms 00/02/10/12/18/1a/2a/30/32/3a/86/8a, the
accumulator immediates 04/14/2c/0d/15/1d/25/2d/35, and 68/6a/8f/c2/
91-97/98/99/0fbe/0fbf/0fab/0fb3/0fba/0fbb had no decode at all
(send-to-evm also treated 49 90 xchg rax,r8 as nop and vault-move
refused 0faf imul).  The same byte sequences run on both machines.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000


def load(name):
    for stub in ("elf_index", "fde_extents"):
        mod = types.ModuleType(stub)
        mod.sections = lambda data: []
        mod.fde_extents = lambda data: []
        sys.modules.setdefault(stub, mod)
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


send = load("send_to_evm_data_json_115")
vault = load("vault_move_115")
MODS = (send, vault)


class FakeImage:
    def __init__(self, code):
        self._code = code
        self.relative = {}

    def code(self, va, size):
        chunk = self._code[va - ENTRY:va - ENTRY + size]
        return chunk + bytes(size - len(chunk))

    def read(self, va, size):
        return self.code(va, size)

    def section_of(self, va):
        return None, None


def run(mod, code, regs=None, cf=False):
    machine = mod.Machine(FakeImage(code))
    for idx, value in (regs or {}).items():
        machine.regs[idx] = value
    machine.cf = cf
    machine.run(ENTRY)
    return machine


def both(code, regs=None, cf=False):
    return [run(mod, code, regs, cf) for mod in MODS]


class Forms(unittest.TestCase):
    def test_push_imm_ret_imm_pop_rm(self):
        for m in both(bytes.fromhex("68ffffffff58c3")):
            self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFFFF)
        for m in both(bytes.fromhex("6a8058c3")):
            self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFF80)
        # 66 68 / 66 58 move a 2-byte slot and keep RAX's upper half.
        for m in both(bytes.fromhex("666834126658c3"), {0: 0x1122334455667788}):
            self.assertEqual(m.regs[0], 0x1122334455661234)
        for mod, m in zip(MODS, both(bytes.fromhex("c20800"))):
            self.assertEqual(m.regs[4], mod.STACK_TOP - 0x100 + 8)
        for m in both(bytes.fromhex("518fc0c3"), {1: 0xDEADBEEF}):
            self.assertEqual(m.regs[0], 0xDEADBEEF)

    def test_xchg_cbw_cwd_movsx(self):
        for m in both(bytes.fromhex("91c3"), {0: 0x1122334455667788, 1: 0x99AABBCCDDEEFF00}):
            self.assertEqual((m.regs[0], m.regs[1]), (0xDDEEFF00, 0x55667788))
        for m in both(bytes.fromhex("86d8c3"), {0: 0x11, 3: 0x22}):
            self.assertEqual((m.regs[0] & 0xFF, m.regs[3] & 0xFF), (0x22, 0x11))
        for m in both(bytes.fromhex("4990c3"), {0: 1, 8: 2}):
            self.assertEqual((m.regs[0], m.regs[8]), (2, 1))
        for m in both(bytes.fromhex("6698c3"), {0: 0x1122334455667780}):
            self.assertEqual(m.regs[0], 0x112233445566FF80)
        for m in both(bytes.fromhex("98c3"), {0: 0x1122334480001234}):
            self.assertEqual(m.regs[0], 0xFFFF1234)
        for m in both(bytes.fromhex("4898c3"), {0: 0x1122334480001234}):
            self.assertEqual(m.regs[0], 0xFFFFFFFF80001234)
        for m in both(bytes.fromhex("6699c3"), {0: 0x8000, 2: 0x1122334455667788}):
            self.assertEqual(m.regs[2], 0x112233445566FFFF)
        for m in both(bytes.fromhex("99c3"), {0: 0x80000000, 2: 0x1122334455667788}):
            self.assertEqual(m.regs[2], 0xFFFFFFFF)
        for m in both(bytes.fromhex("4899c3"), {0: 0x8000000000000000}):
            self.assertEqual(m.regs[2], 0xFFFFFFFFFFFFFFFF)
        for m in both(bytes.fromhex("0fbec3c3"), {3: 0x80}):
            self.assertEqual(m.regs[0], 0xFFFFFF80)
        for m in both(bytes.fromhex("480fbfc3c3"), {3: 0x8001}):
            self.assertEqual(m.regs[0], 0xFFFFFFFFFFFF8001)

    def test_group2_rotates_and_byte_cl(self):
        # ror eax, 4 / rol al, 1 / sar al, 1 / shl al, cl.
        for m in both(bytes.fromhex("c1c804c3"), {0: 0x12345678}):
            self.assertEqual(m.regs[0], 0x81234567)
            self.assertTrue(m.cf)
        for m in both(bytes.fromhex("d0c0c3"), {0: 0x81}):
            self.assertEqual(m.regs[0] & 0xFF, 0x03)
            self.assertTrue(m.cf)
        for m in both(bytes.fromhex("d0f8c3"), {0: 0x81}):
            self.assertEqual(m.regs[0] & 0xFF, 0xC0)
            self.assertTrue(m.cf)
        for m in both(bytes.fromhex("d2e0c3"), {0: 0x11, 1: 2}):
            self.assertEqual(m.regs[0] & 0xFF, 0x44)
        # rcl eax, 4 through a set CF; rcr al, 1 through a set CF.
        for m in both(bytes.fromhex("c1d004c3"), {0: 0x80000000}, cf=True):
            self.assertEqual(m.regs[0], 0x0C)
            self.assertFalse(m.cf)
        for m in both(bytes.fromhex("d0d8c3"), {0: 0x02}, cf=True):
            self.assertEqual(m.regs[0] & 0xFF, 0x81)
            self.assertFalse(m.cf)
        # Masked count 0 writes the truncated result back, flags untouched.
        for m in both(bytes.fromhex("c1e000c3"), {0: 0x1122334455667788}, cf=True):
            self.assertEqual(m.regs[0], 0x55667788)
            self.assertTrue(m.cf)

    def test_group3(self):
        # mul/imul/div/idiv byte forms write AX and keep RAX's upper half.
        for m in both(bytes.fromhex("f6e3c3"), {0: 0x1122334455667734, 3: 0x10}):
            self.assertEqual(m.regs[0], 0x1122334455660340)
            self.assertFalse(m.cf)
        for m in both(bytes.fromhex("f6ebc3"), {0: 0xFE, 3: 3}):
            self.assertEqual(m.regs[0] & 0xFFFF, 0xFFFA)
            self.assertFalse(m.cf)
        for m in both(bytes.fromhex("f6f3c3"), {0: 100, 3: 7}):
            self.assertEqual(m.regs[0] & 0xFFFF, 0x020E)
        for m in both(bytes.fromhex("f6fbc3"), {0: 0xFF9C, 3: 7}):
            self.assertEqual(m.regs[0] & 0xFFFF, 0xFEF2)
        for m in both(bytes.fromhex("f6d3c3"), {3: 0x0F}):
            self.assertEqual(m.regs[3] & 0xFF, 0xF0)
        # Wider mul/imul/idiv and the F6 test form.
        for m in both(bytes.fromhex("f7e3c3"), {0: 0x10000, 3: 0x10000}):
            self.assertEqual((m.regs[0], m.regs[2]), (0, 1))
            self.assertTrue(m.cf)
        for m in both(bytes.fromhex("f7ebc3"), {0: 0xFFFFFFFE, 3: 3}):
            self.assertEqual((m.regs[0], m.regs[2]), (0xFFFFFFFA, 0xFFFFFFFF))
            self.assertFalse(m.cf)
        for m in both(bytes.fromhex("f7fbc3"), {0: 0xFFFFFF9C, 2: 0xFFFFFFFF, 3: 7}):
            self.assertEqual((m.regs[0], m.regs[2]), (0xFFFFFFF2, 0xFFFFFFFE))
        for m in both(bytes.fromhex("f6c30fc3"), {3: 0xF0}):
            self.assertTrue(m.zf)

    def test_byte_alu_and_accumulator_imm(self):
        for m in both(bytes.fromhex("00d8c3"), {0: 0x10, 3: 0x22}):
            self.assertEqual(m.regs[0] & 0xFF, 0x32)
        for m in both(bytes.fromhex("02c3c3"), {0: 0x10, 3: 0x22}):
            self.assertEqual(m.regs[0] & 0xFF, 0x32)
        for m in both(bytes.fromhex("10d8c3"), {0: 0x10, 3: 0x22}, cf=True):
            self.assertEqual(m.regs[0] & 0xFF, 0x33)
        for m in both(bytes.fromhex("18d8c3"), {0: 0x22, 3: 0x10}, cf=True):
            self.assertEqual(m.regs[0] & 0xFF, 0x11)
        for m in both(bytes.fromhex("30d8c3"), {0: 0xFF, 3: 0x0F}):
            self.assertEqual(m.regs[0] & 0xFF, 0xF0)
        for m in both(bytes.fromhex("2ac3c3"), {0: 0x22, 3: 0x10}):
            self.assertEqual(m.regs[0] & 0xFF, 0x12)
        for m in both(bytes.fromhex("8ac3c3"), {0: 0x1122334455667788, 3: 0x42}):
            self.assertEqual(m.regs[0], 0x1122334455667742)
        for m in both(bytes.fromhex("0401c3"), {0: 0x10}):
            self.assertEqual(m.regs[0] & 0xFF, 0x11)
        for m in both(bytes.fromhex("2c01c3"), {0: 0x10}):
            self.assertEqual(m.regs[0] & 0xFF, 0x0F)
        for m in both(bytes.fromhex("2d01000000c3"), {0: 0x1122334455667788}):
            self.assertEqual(m.regs[0], 0x55667787)
        for m in both(bytes.fromhex("35ff000000c3"), {0: 0x0F0F}):
            self.assertEqual(m.regs[0], 0x0FF0)
        for m in both(bytes.fromhex("0d00010000c3"), {0: 0x0F}):
            self.assertEqual(m.regs[0], 0x10F)

    def test_bt_family_and_imul_rm(self):
        for m in both(bytes.fromhex("0fbae005c3"), {0: 0x20}):
            self.assertTrue(m.cf)
            self.assertEqual(m.regs[0], 0x20)
        for m in both(bytes.fromhex("0fbae805c3"), {0: 0}):
            self.assertFalse(m.cf)
            self.assertEqual(m.regs[0], 0x20)
        for m in both(bytes.fromhex("0fbaf005c3"), {0: 0x20}):
            self.assertTrue(m.cf)
            self.assertEqual(m.regs[0], 0)
        for m in both(bytes.fromhex("0fbaf805c3"), {0: 0x20}):
            self.assertTrue(m.cf)
            self.assertEqual(m.regs[0], 0)
        for m in both(bytes.fromhex("0fabd8c3"), {0: 0, 3: 5}):
            self.assertEqual(m.regs[0], 0x20)
        for m in both(bytes.fromhex("0fbbd8c3"), {0: 0x20, 3: 5}):
            self.assertTrue(m.cf)
            self.assertEqual(m.regs[0], 0)
        for m in both(bytes.fromhex("0fafc3c3"), {0: 0x10000, 3: 0x10000}):
            self.assertEqual(m.regs[0], 0)
            self.assertTrue(m.cf)
            self.assertTrue(m.of)


if __name__ == "__main__":
    unittest.main()
