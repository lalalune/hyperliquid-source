import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import rmp_map_pairs_115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


class ImulCfOfTests(unittest.TestCase):
    """IMUL r, r/m, imm: CF=OF=1 iff the full product does not fit the
    truncated sign-extended result (Intel SDM); SF/ZF/PF are undefined.

    Regression: the handler set of=None and left cf stale, so a jb after
    imul read the previous instruction's CF and jo always failed.
    Sibling re11_*_115 emulators already model CF/OF this way.
    """

    def run_imul(self, code, rax, stale_cf):
        m = target.Machine(FakeImage(code))
        m.regs[0] = rax
        m.cf = stale_cf  # stale: imul must overwrite it either way
        m.of = stale_cf
        m.step(m.image.base)
        return m

    def test_cf_of_from_truncation(self):
        cases = [
            # (code, rax, expected result, expected CF=OF)
            (b"\x48\x6b\xc0\x03", 2, 6, False),                    # imul rax, rax, 3
            (b"\x48\x6b\xc0\x04", 1 << 62, 0, True),               # 2^64 truncates to 0
            (b"\x48\x6b\xc0\x02", (1 << 64) - 1, (1 << 64) - 2, False),  # -1 * 2 = -2 fits
            (b"\x48\x6b\xc0\x02", 1 << 62, 1 << 63, True),         # 2^63 does not fit signed
            (b"\x48\x69\xc0\xff\xff\xff\xff", 3, (1 << 64) - 3, False),  # imul rax, rax, -1
            (b"\x6b\xc0\x04", 1 << 30, 0, True),                   # imul eax, eax, 4
            (b"\x6b\xc0\x03", 2, 6, False),                        # imul eax, eax, 3
        ]
        for code, rax, result, flag in cases:
            for stale in (True, False):
                with self.subTest(code=code.hex(), rax=hex(rax), stale=stale):
                    m = self.run_imul(code, rax, stale)
                    self.assertEqual(m.regs[0], result)
                    self.assertIs(m.cf, flag)
                    self.assertIs(m.of, flag)
                    self.assertIs(m.cond(2, 0x1000), flag)   # jb
                    self.assertIs(m.cond(0, 0x1000), flag)   # jo

    def test_jb_after_imul_uses_imul_cf(self):
        # imul rax, rax, 4 ; jb +0x10 -- taken only on truncation.
        m = target.Machine(FakeImage(b"\x48\x6b\xc0\x04\x72\x10"))
        m.regs[0] = 1 << 62
        m.cf = False
        nxt = m.step(m.image.base)
        self.assertEqual(m.step(nxt), nxt + 2 + 0x10)
        m = target.Machine(FakeImage(b"\x48\x6b\xc0\x04\x72\x10"))
        m.regs[0] = 2
        m.cf = True  # stale CF must not take the branch
        nxt = m.step(m.image.base)
        self.assertEqual(m.step(nxt), nxt + 2)


if __name__ == "__main__":
    unittest.main()
