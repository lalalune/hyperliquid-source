import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_vote_weight_writer_115 as target  # noqa: E402

_ImageBase = (
    getattr(target, "Image", None)
    or getattr(getattr(target, "base", None), "Image", None)
    or getattr(getattr(target, "B", None), "Image", object)
)


class FakeImage(_ImageBase):
    def __init__(self, code, base=0x1000):
        self.base = base
        self.code = bytes(code)
        self.cache = {}
        self.icache = {}

    def read(self, va, n):
        off = va - self.base
        if off < 0 or off >= len(self.code):
            raise AssertionError(f"unexpected read at 0x{va:x}")
        chunk = self.code[off : off + n]
        if len(chunk) < n:
            chunk += b"\x90" * (n - len(chunk))
        return chunk


class Movzx16BitWidthTests(unittest.TestCase):
    def run_code(self, code, rax=0x1122334455667788, rcx=0, mem=None):
        img = FakeImage(code + b"\xc3")
        m = target.Machine(img, {})
        m.regs[0] = rax
        m.regs[1] = rcx
        if mem:
            for addr, raw in mem.items():
                for i, b in enumerate(raw):
                    m.mem[addr + i] = b
        m.run(img.base)
        return m

    def test_movzx_16bit_preserves_upper_48_bits(self):
        # 66 0F B6 C1 = movzx ax, cl (reg source)
        m = self.run_code(b"\x66\x0f\xb6\xc1", rax=0x1122334455667788, rcx=0xDEADBEEF000000AB)
        self.assertEqual(m.regs[0], 0x11223344556600AB)

        # 66 0F B7 C1 = movzx ax, cx (reg source)
        m = self.run_code(b"\x66\x0f\xb7\xc1", rax=0x1122334455667788, rcx=0xDEADBEEF0000BEEF)
        self.assertEqual(m.regs[0], 0x112233445566BEEF)

        # 66 0F B6 01 = movzx ax, byte ptr [rcx] (mem source)
        addr = 0x2000_0000
        m = self.run_code(b"\x66\x0f\xb6\x01", rax=0xAABBCCDDEEFF9988, rcx=addr, mem={addr: b"\x5c\xfe"})
        self.assertEqual(m.regs[0], 0xAABBCCDDEEFF005C)

        # 66 0F B7 01 = movzx ax, word ptr [rcx] (mem source)
        m = self.run_code(b"\x66\x0f\xb7\x01", rax=0xAABBCCDDEEFF9988, rcx=addr, mem={addr: b"\x34\x12"})
        self.assertEqual(m.regs[0], 0xAABBCCDDEEFF1234)

    def test_movzx_32bit_and_64bit_zero_extend(self):
        # 0F B6 C1 = movzx eax, cl (32-bit zero-extends bits 32..63)
        m = self.run_code(b"\x0f\xb6\xc1", rax=0x1122334455667788, rcx=0xFF)
        self.assertEqual(m.regs[0], 0x00000000000000FF)

        # 0F B7 C1 = movzx eax, cx
        m = self.run_code(b"\x0f\xb7\xc1", rax=0x1122334455667788, rcx=0xCAFE)
        self.assertEqual(m.regs[0], 0x000000000000CAFE)

        # 48 0F B6 C1 = movzx rax, cl
        m = self.run_code(b"\x48\x0f\xb6\xc1", rax=0x1122334455667788, rcx=0x7F)
        self.assertEqual(m.regs[0], 0x000000000000007F)

        # 66 48 0F B7 C1 = movzx rax, cx (REX.W overrides 0x66)
        m = self.run_code(b"\x66\x48\x0f\xb7\xc1", rax=0x1122334455667788, rcx=0xBEEF)
        self.assertEqual(m.regs[0], 0x000000000000BEEF)


if __name__ == "__main__":
    unittest.main()
