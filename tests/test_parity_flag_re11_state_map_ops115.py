import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_state_map_ops115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class ParityFlagTests(unittest.TestCase):
    """PF (parity of the low result byte) + JP/JNP/SETP per Intel SDM.

    Regression: this subclass overrides flags_add/flags_sub (for OF)
    without setting pf, so PF stayed at its reset/stale value after
    add/sub/cmp/inc/dec, and cond() had no 10/11 arm, so jp/jnp/setp
    raised ToolError instead of branching. The base emulator and
    sibling evm_*_115 emulators already model PF.
    """

    def make_machine(self, code, rax=0, rcx=0):
        m = target.Mach(FakeImage(code))
        m.regs[0] = rax
        m.regs[1] = rcx
        m.pf = None  # stale/unmodelled: a defining op must overwrite it
        return m

    def check(self, code, rax, rcx, pf):
        m = self.make_machine(code, rax=rax, rcx=rcx)
        m.step(m.image.base)
        self.assertIs(m.pf, pf)
        self.assertIs(m.cond(10, 0x1000), pf)       # jp
        self.assertIs(m.cond(11, 0x1000), not pf)   # jnp
        return m

    def test_pf_from_defining_ops(self):
        cases = [
            (b"\x48\x01\xc8", 1, 2, True),    # add rax,rcx -> 3
            (b"\x48\x01\xc8", 1, 1, False),   # -> 2
            (b"\x48\x01\xc8", 0xFF00, 0, True),
            (b"\x48\x01\xc8", 0x100, 1, False),
            (b"\x48\x29\xc8", 5, 2, True),    # sub -> 3
            (b"\x48\x29\xc8", 5, 3, False),   # -> 2
            (b"\x48\x39\xc8", 5, 3, False),   # cmp -> 2
            (b"\x48\x39\xc8", 5, 2, True),    # cmp -> 3
            (b"\x48\x85\xc0", 3, 0, True),    # test (base flags_logic)
            (b"\x48\x85\xc0", 1, 0, False),
            (b"\x48\xff\xc0", 2, 0, True),    # inc -> 3
            (b"\x48\xff\xc8", 3, 0, False),   # dec -> 2
            (b"\x84\xc0", 0x80, 0, False),     # test al,al
            (b"\x85\xc0", 0x103, 0, True),     # test eax,eax low byte 3
        ]
        for code, rax, rcx, pf in cases:
            with self.subTest(code=code.hex(), rax=hex(rax), rcx=hex(rcx)):
                self.check(code, rax, rcx, pf)

    def test_jp_and_setp_execute(self):
        m = self.make_machine(b"\x48\x01\xc8\x7a\x10", rax=1, rcx=2)
        nxt = m.step(m.image.base)
        self.assertEqual(m.step(nxt), nxt + 2 + 0x10)
        m = self.make_machine(b"\x48\x01\xc8\x7b\x10", rax=1, rcx=1)
        nxt = m.step(m.image.base)
        self.assertEqual(m.step(nxt), nxt + 2 + 0x10)
        m = self.make_machine(b"\x48\x29\xc8\x0f\x9a\xc0", rax=5, rcx=2)
        nxt = m.step(m.image.base)
        m.step(nxt)
        self.assertEqual(m.regs[0] & 0xFF, 1)

    def test_reset_initialises_pf(self):
        m = target.Mach(FakeImage(b"\x90"))
        self.assertIs(m.pf, False)


if __name__ == "__main__":
    unittest.main()
