import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dex_registry_container_writers_115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\xc3"
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class DexXchg90RexBTests(unittest.TestCase):
    def run_snippet(self, code, rax, r8):
        img = FakeImage(code)
        m = target.Machine(img, set(), {}, {}, set())
        m.regs[0] = rax
        m.regs[8] = r8
        m.run(img.base, limit=10)
        return m.regs[0], m.regs[8]

    def test_rex_b_90_decodes_and_executes_xchg_r8_rax(self):
        # 41 90 = xchg r8d, eax (zero-extends both)
        rax, r8 = self.run_snippet(b"\x41\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        self.assertEqual(rax, 0x0000_0000_CCCC_DDDD)
        self.assertEqual(r8, 0x0000_0000_AAAA_BBBB)

        # 49 90 = xchg r8, rax (64-bit swap)
        rax2, r82 = self.run_snippet(b"\x49\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        self.assertEqual(rax2, 0x3333_4444_CCCC_DDDD)
        self.assertEqual(r82, 0x1111_2222_AAAA_BBBB)

        # 66 41 90 = xchg r8w, ax (16-bit swap preserving upper 48 bits)
        rax3, r83 = self.run_snippet(b"\x66\x41\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        self.assertEqual(rax3, 0x1111_2222_AAAA_DDDD)
        self.assertEqual(r83, 0x3333_4444_CCCC_BBBB)

        # 90 and 48 90 stay NOP
        rax4, r84 = self.run_snippet(b"\x90\x48\x90", 0x1111_2222_AAAA_BBBB, 0x3333_4444_CCCC_DDDD)
        self.assertEqual(rax4, 0x1111_2222_AAAA_BBBB)
        self.assertEqual(r84, 0x3333_4444_CCCC_DDDD)


if __name__ == "__main__":
    unittest.main()
