import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_wei_user_record_115 as target  # noqa: E402


BASE = 0x1000
DATA = 0x2000_0000


class FakeImage:
    relative = {}

    def __init__(self, code):
        self.raw = bytes(code) + b"\x90" * 32

    def code(self, va, size):
        return self.raw[va - BASE:va - BASE + size]


def machine(code):
    return target.Machine(FakeImage(code))

class ImulImmediateFlagTests(unittest.TestCase):
    def flags_after(self, code, rcx, cf):
        m = machine(code)
        m.regs[1] = rcx
        m.cf = cf
        m.step(BASE)
        return m

    def test_cf_and_of_follow_the_product(self):
        cases = (
            (b"\x48\x6b\xc1\x04", 1 << 62, True),                  # imul rax, rcx, 4
            (b"\x48\x6b\xc1\x04", 5, False),
            (b"\x48\x6b\xc1\xff", 1 << 63, True),                  # -1 * INT64_MIN
            (b"\x48\x6b\xc1\x04", (1 << 64) - 5, False),           # -5 * 4
            (b"\x69\xc1\x00\x00\x01\x00", 0x8000, True),          # imul eax, ecx, 0x10000
            (b"\x69\xc1\x00\x00\x01\x00", 0x7fff, False),
        )
        for code, rcx, want in cases:
            for stale in (False, True):
                m = self.flags_after(code, rcx, stale)
                self.assertEqual((m.cf, m.of), (want, want), (code.hex(), hex(rcx), stale))

    def test_jb_after_imul_uses_the_product(self):
        m = self.flags_after(b"\x48\x6b\xc1\x04\x72\x10", 5, True)
        self.assertEqual(m.step(BASE + 4), BASE + 6)
        self.assertEqual(m.regs[0], 20)


if __name__ == "__main__":
    unittest.main()
