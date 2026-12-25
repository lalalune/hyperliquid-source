import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_state_serializer_115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16
        self.cache = {}

    def read(self, va, n):
        off = va - self.base
        return self.buf[off:off + n]


class ImulCfOfTests(unittest.TestCase):
    """IMUL r, r/m, imm: CF=OF=1 iff the full product does not fit the
    truncated sign-extended result (Intel SDM).

    Regression: the handler left CF/OF stale, so a following setb/cmovb
    read the previous instruction's CF. Sibling rmp_pair_vec_115 and
    rmp_map_pairs_115 emulators already model CF/OF this way.
    """

    def run_code(self, code, rax, stale):
        m = target.Machine(FakeImage(code), {})
        m.regs[0] = rax
        m.cf = m.of = stale  # stale: imul must overwrite both either way
        m.run(0x1000)
        return m

    def test_cf_of_from_truncation(self):
        cases = [
            (b"\x48\x6b\xc0\x03\xc3", 2, 6, False),                 # imul rax, rax, 3
            (b"\x48\x6b\xc0\x04\xc3", 1 << 62, 0, True),            # 2^64 truncates to 0
            (b"\x48\x6b\xc0\x02\xc3", (1 << 64) - 1, (1 << 64) - 2, False),  # -1*2 fits
            (b"\x48\x6b\xc0\x02\xc3", 1 << 62, 1 << 63, True),      # 2^63 signed overflow
            (b"\x6b\xc0\x04\xc3", 1 << 30, 0, True),                # imul eax, eax, 4
            (b"\x6b\xc0\x03\xc3", 2, 6, False),                     # imul eax, eax, 3
        ]
        for code, rax, result, flag in cases:
            for stale in (True, False):
                with self.subTest(code=code.hex(), rax=hex(rax), stale=stale):
                    m = self.run_code(code, rax, stale)
                    self.assertEqual(m.regs[0], result)
                    self.assertIs(m.cf, flag)
                    self.assertIs(m.of, flag)

    def test_setb_after_imul_uses_imul_cf(self):
        # imul rax, rax, 4 ; setb al ; ret
        code = b"\x48\x6b\xc0\x04\x0f\x92\xc0\xc3"
        m = self.run_code(code, 1 << 62, False)
        self.assertEqual(m.regs[0] & 0xff, 1)
        m = self.run_code(code, 2, True)  # stale CF must not set the byte
        self.assertEqual(m.regs[0] & 0xff, 0)


if __name__ == "__main__":
    unittest.main()
