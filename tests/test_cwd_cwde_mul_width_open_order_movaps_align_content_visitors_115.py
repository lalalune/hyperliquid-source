import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
# Both tools import ELF helpers at module level; the decoder/evaluator
# paths under test never call them.
for _name, _attrs in (("elf_index", {"sections": lambda data: {}}),
                      ("fde_extents", {"eh_frame_records": lambda data: (None, []),
                                       "uleb": lambda data, p, end: (0, p)})):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        for _k, _v in _attrs.items():
            setattr(_mod, _k, _v)
        sys.modules[_name] = _mod

import open_order_threshold_115 as order  # noqa: E402
import re010_content_map_seq_visitors_115 as visitors  # noqa: E402

BASE = 0x1000


def run_order(code, rax=0, rcx=0, rdx=0):
    insn = order.decode_one(bytes(code) + b"\x90" * 16, 0, BASE)
    ret = order.decode_one(b"\xc3" + b"\x90" * 16, 0, BASE + insn.size)
    machine = order.Machine(None, [insn, ret])
    machine.regs[0], machine.regs[1], machine.regs[2] = rax, rcx, rdx
    machine.regs[4] = 0x8000
    machine.run(BASE)
    return machine


class _FakeImg:
    def __init__(self, code):
        self.code = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        return self.code[va - BASE:va - BASE + n]


def run_visitor(code, addr):
    insn = visitors.decode(_FakeImg(code), BASE)
    machine = visitors.Machine.__new__(visitors.Machine)
    machine.out = bytearray(visitors.OUT_SIZE)
    machine.acc = bytearray(visitors.ACC_SIZE)
    machine.des = bytearray(visitors.DES_SIZE)
    machine.stack = bytearray(0x200)
    machine.heap = []
    machine.r = [0] * 16
    machine.x = [bytes(range(16))] * 16
    machine.r[0] = addr
    machine.step(insn, BASE + insn.size)
    return machine


class CwdCwdeTests(unittest.TestCase):
    def test_cwd_sign_extends_ax_into_dx_only(self):
        # 66 99 = cwd: dx = sign of ax, upper rdx bits preserved.
        m = run_order(b"\x66\x99", rax=0x123456789ABC8000, rdx=0x1111222233334444)
        self.assertEqual(m.regs[2], 0x111122223333FFFF)
        m = run_order(b"\x66\x99", rax=0x123456789ABC7FFF, rdx=0x1111222233334444)
        self.assertEqual(m.regs[2], 0x1111222233330000)

    def test_cdq_and_cqo_controls(self):
        m = run_order(b"\x99", rax=0x80000000, rdx=0x1111222233334444)
        self.assertEqual(m.regs[2], 0xFFFFFFFF)
        m = run_order(b"\x48\x99", rax=1 << 63, rdx=0)
        self.assertEqual(m.regs[2], (1 << 64) - 1)

    def test_cwde_sign_extends_ax_and_zeroes_upper(self):
        m = run_order(b"\x98", rax=0x123456789ABC8000)
        self.assertEqual(m.regs[0], 0xFFFF8000)
        m = run_order(b"\x98", rax=0x123456789ABC7FFF)
        self.assertEqual(m.regs[0], 0x00007FFF)


class MulWidthTests(unittest.TestCase):
    def test_mul32_product_lands_in_edx_eax(self):
        # f7 e1 = mul ecx: 0x100000000 * 3 split as edx:eax, CF/OF set.
        m = run_order(b"\xf7\xe1", rax=0xFFFFFFFF00000000 | 0x80000000, rcx=4)
        self.assertEqual((m.regs[2], m.regs[0]), (2, 0))
        self.assertTrue(m.cf and m.of)

    def test_mul16_product_lands_in_dx_ax(self):
        # 66 f7 e1 = mul cx: upper rax/rdx bits preserved.
        m = run_order(b"\x66\xf7\xe1", rax=0x1111222233338000, rcx=4,
                      rdx=0x4444555566667777)
        self.assertEqual(m.regs[0], 0x1111222233330000)
        self.assertEqual(m.regs[2], 0x4444555566660002)
        self.assertTrue(m.cf and m.of)

    def test_imul32_negative_product(self):
        # f7 e9 = imul ecx: -2 * 3 = -6 fits eax, edx = sign extension.
        m = run_order(b"\xf7\xe9", rax=0xFFFFFFFE, rcx=3)
        self.assertEqual((m.regs[2], m.regs[0]), (0xFFFFFFFF, 0xFFFFFFFA))
        self.assertFalse(m.cf or m.of)

    def test_mul64_control(self):
        m = run_order(b"\x48\xf7\xe1", rax=1 << 63, rcx=2)
        self.assertEqual((m.regs[2], m.regs[0]), (1, 0))
        self.assertTrue(m.cf and m.of)


class MovapsAlignTests(unittest.TestCase):
    ADDR = visitors.STACK_TOP - 0x100  # 16-byte aligned, inside the stack arena

    def test_movaps_aligned_load_store(self):
        m = run_visitor(b"\x0f\x28\x00", self.ADDR)   # movaps xmm0, [rax]
        self.assertEqual(m.x[0], bytes(16))
        m = run_visitor(b"\x0f\x29\x00", self.ADDR)   # movaps [rax], xmm0
        self.assertEqual(bytes(m.stack[0x100:0x110]), bytes(range(16)))

    def test_movaps_unaligned_is_rejected(self):
        for code in (b"\x0f\x28\x00", b"\x0f\x29\x00"):
            with self.assertRaises(visitors.Fault, msg=code.hex()):
                run_visitor(code, self.ADDR + 1)

    def test_movups_unaligned_still_works(self):
        for code in (b"\x0f\x10\x00", b"\x0f\x11\x00"):
            run_visitor(code, self.ADDR + 1)


if __name__ == "__main__":
    unittest.main()
