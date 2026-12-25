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


class MovqRexWTests(unittest.TestCase):
    def run_code(self, code, rax=0, rdi=0, mem=None):
        img = FakeImage(code + b"\xc3")
        m = target.Machine(img, {})
        m.regs[0] = rax
        m.regs[7] = rdi
        if mem:
            for addr, raw in mem.items():
                for i, b in enumerate(raw):
                    m.mem[addr + i] = b
        m.run(img.base)
        return m

    def test_movq_rexw_loads_full_64bit_register_and_memory(self):
        val = 0x1122334455667788
        m = self.run_code(b"\x66\x48\x0f\x6e\xc0", rax=val)
        self.assertEqual(m.xmm[0], val)
        addr = 0x1000_0200
        m2 = self.run_code(b"\x66\x48\x0f\x6e\x07", rdi=addr, mem={addr: val.to_bytes(8, "little")})
        self.assertEqual(m2.xmm[0], val)

    def test_movd_without_rexw_still_zero_extends_32bit(self):
        val = 0x1122334455667788
        m = self.run_code(b"\x66\x0f\x6e\xc0", rax=val)
        self.assertEqual(m.xmm[0], 0x55667788)


if __name__ == "__main__":
    unittest.main()
