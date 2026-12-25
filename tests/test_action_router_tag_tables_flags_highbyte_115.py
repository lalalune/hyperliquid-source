#!/usr/bin/env python3
"""Regression tests for node #115 evaluator defects in two action tools.

action_router_115:
- LEA mod=3 (8D C0) is #UD; it silently loaded the register index as an
  address instead of raising EmuError.
- ADD (01 / 81 /0 / 83 /0) never set CF/ZF, so a following JAE/JE read
  stale flags.
- Without REX, byte fields 4-7 are AH/CH/DH/BH: 84 E0 (test ah, al) and
  0F B6 C4 (movzx eax, ah) silently used SPL.
- Memory BT masked the bit offset to the operand width; BT [mem], r64
  addresses a bit string, so offset 72 selects byte 9 bit 0, not bit 8.
- MOVAPS (0F 28/29) performed unaligned memory accesses.

action_tag_tables_115:
- 66h push/pop r16 moved an 8-byte slot and pop clobbered the upper 48.
- ADD/XOR (01, 31, 80/81/83 /0) never set CF/ZF.
- MOV r, imm truncated every form to imm32: 48 B8.. is MOVABS imm64 and
  66 B8.. is imm16, so value and next RIP were both wrong.
- Without REX, B4 (mov ah, imm8), 80 C4 01 (add ah, 1), 0F 94 C4
  (sete ah) and 0F B6 C4 (movzx eax, ah) silently used SPL.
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


router = load("action_router_115")
tables = load("action_tag_tables_115")
ENTRY = 0x400000


class RouterImage:
    def __init__(self, code):
        self.code = bytes(code)

    def byte(self, va):
        if ENTRY <= va < ENTRY + len(self.code):
            return self.code[va - ENTRY]
        return 0

    def read(self, va, n):
        return bytes(self.byte(va + i) for i in range(n))


def emu(hexcode, regs=None, mem=None):
    m = router.Emu.__new__(router.Emu)
    m.img = RouterImage(bytes.fromhex(hexcode))
    m.mem = dict(mem or {})
    m.r = [0] * 16
    m.cf = m.zf = False
    m.trace = []
    m.visited = set()
    m.rip = ENTRY
    for i, v in (regs or {}).items():
        m.r[i] = v
    return m


class Router(unittest.TestCase):
    def test_lea_mod3_refused_memory_ok(self):
        with self.assertRaises(router.EmuError):
            emu("8dc0").step()
        m = emu("488d042500100000")  # lea rax, [0x1000]
        m.step()
        self.assertEqual(m.r[0], 0x1000)

    def test_add_sets_cf_zf(self):
        m = emu("4883c0ff", {0: 1})  # add rax, -1 -> 0, CF=1, ZF=1
        m.cf = m.zf = False
        m.step()
        self.assertEqual((m.r[0], m.cf, m.zf), (0, True, True))
        m = emu("4801c8", {0: (1 << 64) - 1, 1: 1})  # add rax, rcx
        m.step()
        self.assertEqual((m.r[0], m.cf, m.zf), (0, True, True))
        m = emu("83c001", {0: 0xFFFFFFFF})  # add eax, 1 wraps at 32 bits
        m.step()
        self.assertEqual((m.r[0], m.cf, m.zf), (0, True, True))
        m = emu("4883c001", {0: 1})  # no carry, no zero
        m.cf = m.zf = True
        m.step()
        self.assertEqual((m.r[0], m.cf, m.zf), (2, False, False))

    def test_high_byte_refused_rex_ok(self):
        for hexcode in ("84e0", "84c4", "0fb6c4"):
            with self.assertRaises(router.EmuError, msg=hexcode):
                emu(hexcode).step()
        m = emu("4084e0", {0: 0xFF, 4: 0x0F})  # test al, spl with REX present
        m.step()
        self.assertFalse(m.zf)
        m = emu("400fb6c4", {4: 0x1234})  # movzx eax, spl
        m.step()
        self.assertEqual(m.r[0], 0x34)

    def test_bt_memory_bit_string(self):
        # 48 0f a3 08 = bt [rax], rcx ; offset 72 -> byte 9 bit 0.
        mem = {0x1009: 0x01, 0x1001: 0x00}
        m = emu("480fa308", {0: 0x1000, 1: 72}, mem)
        m.step()
        self.assertTrue(m.cf)
        m = emu("480fa308", {0: 0x1000, 1: 73}, mem)  # byte 9 bit 1 = 0
        m.cf = True
        m.step()
        self.assertFalse(m.cf)
        # Register BT still masks the offset to the operand width.
        m = emu("480fa3c8", {0: 0x100, 1: 72})  # bt rax, rcx -> bit 8
        m.step()
        self.assertTrue(m.cf)

    def test_movaps_unaligned_refused(self):
        # 0f 28 00 = movaps xmm0, [rax]
        with self.assertRaises(router.EmuError):
            emu("0f2800", {0: 0x1008}).step()
        with self.assertRaises(router.EmuError):
            emu("0f2900", {0: 0x1008}).step()
        m = emu("0f2800", {0: 0x1000}, {0x1000 + i: i for i in range(16)})
        m.step()
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(16)), "little"))


class TablesImage:
    def __init__(self, code):
        self.code = bytes(code)

    def read(self, va, n):
        out = bytearray(n)
        for i in range(n):
            if ENTRY <= va + i < ENTRY + len(self.code):
                out[i] = self.code[va + i - ENTRY]
        return bytes(out)


class TablesMem:
    def __init__(self, code):
        self.image = TablesImage(code)
        self.bytes = {}

    def u(self, va, n):
        return int.from_bytes(bytes(self.bytes.get(va + i, 0) for i in range(n)), "little")

    def w(self, va, n, val):
        for i, b in enumerate((val & ((1 << (8 * n)) - 1)).to_bytes(n, "little")):
            self.bytes[va + i] = b

    def _find(self, va, n):
        return None, 0


def temu(hexcode, regs=None, mem=None):
    m = tables.Emu.__new__(tables.Emu)
    m.mem = TablesMem(bytes.fromhex(hexcode))
    m.mem.bytes.update(mem or {})
    m.r = [0] * 16
    m.cf = m.zf = 0
    m.calls = []
    m.rip = ENTRY
    m.done = False
    m.steps = 0
    for i, v in (regs or {}).items():
        m.r[i] = v
    return m


class TagTables(unittest.TestCase):
    def test_push_pop_r16(self):
        m = temu("6650", {0: 0x1122334455667788, 4: 0x8000})  # push ax
        m.step()
        self.assertEqual(m.r[4], 0x7FFE)
        self.assertEqual(m.mem.u(0x7FFE, 2), 0x7788)
        m = temu("6658", {0: 0x1122334455660000, 4: 0x7FFE},
                 {0x7FFE: 0x88, 0x7FFF: 0x77})  # pop ax keeps upper 48
        m.step()
        self.assertEqual(m.r[4], 0x8000)
        self.assertEqual(m.r[0], 0x1122334455667788)
        m = temu("6654", {4: 0x8000})  # push sp pushes pre-decrement value
        m.step()
        self.assertEqual(m.mem.u(0x7FFE, 2), 0x8000)
        m = temu("50", {0: 0x1122334455667788, 4: 0x8000})  # push rax control
        m.step()
        self.assertEqual(m.r[4], 0x7FF8)

    def test_add_xor_flags(self):
        m = temu("4883c0ff", {0: 1})  # add rax, -1
        m.step()
        self.assertEqual((m.r[0], m.cf, m.zf), (0, 1, 1))
        m = temu("4801c8", {0: (1 << 64) - 1, 1: 1})  # add rax, rcx
        m.step()
        self.assertEqual((m.r[0], m.cf, m.zf), (0, 1, 1))
        m = temu("4831c0", {0: 0xDEAD})  # xor rax, rax
        m.cf = 1
        m.step()
        self.assertEqual((m.r[0], m.cf, m.zf), (0, 0, 1))
        m = temu("80c0ff", {0: 1})  # add al, 0xff wraps at 8 bits
        m.step()
        self.assertEqual((m.r[0] & 0xFF, m.cf, m.zf), (0, 1, 1))

    def test_mov_imm_widths(self):
        m = temu("48b88877665544332211")  # movabs rax, imm64
        m.step()
        self.assertEqual(m.r[0], 0x1122334455667788)
        self.assertEqual(m.rip, ENTRY + 10)
        m = temu("66b83412", {0: 0x1122334455660000})  # mov ax, imm16
        m.step()
        self.assertEqual(m.r[0], 0x1122334455661234)
        self.assertEqual(m.rip, ENTRY + 4)
        m = temu("b8ffffffff", {0: 0x1122334455667788})  # mov eax, imm32
        m.step()
        self.assertEqual(m.r[0], 0xFFFFFFFF)
        self.assertEqual(m.rip, ENTRY + 5)

    def test_high_byte_refused_rex_ok(self):
        for hexcode in ("b401", "80c401", "80ec01", "0f94c4", "0fb6c4"):
            with self.assertRaises(tables.Fault, msg=hexcode):
                temu(hexcode).step()
        m = temu("40b401")  # mov spl, 1 with REX present
        m.step()
        self.assertEqual(m.r[4] & 0xFF, 1)
        m = temu("400fb6c4", {4: 0x1234})  # movzx eax, spl
        m.step()
        self.assertEqual(m.r[0], 0x34)


if __name__ == "__main__":
    unittest.main()
