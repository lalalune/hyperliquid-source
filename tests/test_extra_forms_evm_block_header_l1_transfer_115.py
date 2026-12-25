import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_block_header_vec_115  # noqa: E402
import evm_l1_to_evm_transfer_115  # noqa: E402

MODULES = (evm_block_header_vec_115, evm_l1_to_evm_transfer_115)


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 32
        self.relative = {}

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


def make(mod, code, regs=None):
    m = mod.Machine(FakeImage(code))
    m.of = False
    for i, v in (regs or {}).items():
        m.regs[i] = v
    return m


class ExtraFormsTests(unittest.TestCase):
    def test_push_imm_and_ret_imm16(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = make(mod, b"\x6a\xff\x68\x78\x56\x34\x12")
                rsp = m.regs[4]
                nxt = m.step(0x1000)
                self.assertEqual(m.load(m.regs[4], 8), (1 << 64) - 1)
                m.step(nxt)
                self.assertEqual(m.load(m.regs[4], 8), 0x12345678)
                self.assertEqual(m.regs[4], rsp - 16)
                m2 = make(mod, b"\xc2\x10\x00")
                m2.push(0x4242)
                rsp2 = m2.regs[4]
                self.assertEqual(m2.step(0x1000), 0x4242)
                self.assertEqual(m2.regs[4], rsp2 + 8 + 16)

    def test_cbw_cwd_family(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = make(mod, b"\x48\x98\x48\x99", {0: 0xFFFFFFFF80000000})
                nxt = m.step(0x1000)
                self.assertEqual(m.regs[0], (1 << 64) - 0x80000000)
                m.step(nxt)
                self.assertEqual(m.regs[2], (1 << 64) - 1)

    def test_movsx_imul_bt_byte_forms(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                # movsx eax, cl ; imul eax, ecx ; bt eax, 3 ; mov dl, cl ; xchg cl, dl
                m = make(mod, b"\x0f\xbe\xc1\x0f\xaf\xc1\x0f\xba\xe0\x03\x8a\xd1\x86\xca",
                         {1: 0x80, 2: 0})
                va = 0x1000
                va = m.step(va)
                self.assertEqual(m.regs[0], 0xFFFFFF80)
                va = m.step(va)
                self.assertFalse(m.cf or m.of)
                self.assertEqual(m.regs[0], (1 << 32) - 16384)
                va = m.step(va)
                va = m.step(va)
                self.assertEqual(m.regs[2] & 0xFF, 0x80)
                m.step(va)
                self.assertEqual(m.regs[1] & 0xFF, 0x80)

    def test_pop_rm_and_group3_test_alias(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = make(mod, b"\x8f\xc0\xf6\xc8\x0f", {0: 0xF0})
                m.push(0xABCD)
                va = m.step(0x1000)
                self.assertEqual(m.regs[0], 0xABCD)
                m.step(va)  # test al, 0x0f (f6 /1 alias)
                self.assertFalse(m.zf)


if __name__ == "__main__":
    unittest.main()
