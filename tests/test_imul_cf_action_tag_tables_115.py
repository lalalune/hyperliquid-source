import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_tag_tables_115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def read(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


class FakeMem:
    def __init__(self, code):
        self.image = FakeImage(code)

    def u(self, va, n):
        raise AssertionError("no memory operand in this test")

    def w(self, va, n, val):
        raise AssertionError("no memory operand in this test")


class ImulCfTests(unittest.TestCase):
    """IMUL r, r/m, imm8 (6B): CF=1 iff the full product does not fit
    the truncated sign-extended result (Intel SDM; OF is the same but
    this interpreter only keeps CF/ZF).

    Regression: the handler left CF stale, so the cmovb form this
    interpreter decodes (0F 42) read the previous instruction's CF.
    """

    def run_code(self, code, rax, stale_cf):
        emu = target.Emu(FakeMem(code))
        emu.r[0] = rax
        emu.r[3] = 0x1111
        emu.cf = stale_cf  # stale: imul must overwrite it either way
        emu.run(0x1000)
        return emu

    def test_cf_from_truncation(self):
        cases = [
            (b"\x48\x6b\xc0\x03\xc3", 2, 6, 0),
            (b"\x48\x6b\xc0\x04\xc3", 1 << 62, 0, 1),
            (b"\x48\x6b\xc0\x02\xc3", (1 << 64) - 1, (1 << 64) - 2, 0),
            (b"\x48\x6b\xc0\x02\xc3", 1 << 62, 1 << 63, 1),
            (b"\x6b\xc0\x04\xc3", 1 << 30, 0, 1),   # imul eax, eax, 4
            (b"\x6b\xc0\x03\xc3", 2, 6, 0),
        ]
        for code, rax, result, cf in cases:
            for stale in (0, 1):
                with self.subTest(code=code.hex(), rax=hex(rax), stale=stale):
                    emu = self.run_code(code, rax, stale)
                    self.assertEqual(emu.r[0], result)
                    self.assertEqual(emu.cf, cf)

    def test_cmovb_after_imul_uses_imul_cf(self):
        # imul rax, rax, 4 ; cmovb rbx, rax ; ret
        code = b"\x48\x6b\xc0\x04\x48\x0f\x42\xd8\xc3"
        emu = self.run_code(code, 1 << 62, 0)
        self.assertEqual(emu.r[3], 0)       # truncated product moved
        emu = self.run_code(code, 2, 1)     # stale CF must not move
        self.assertEqual(emu.r[3], 0x1111)


if __name__ == "__main__":
    unittest.main()
