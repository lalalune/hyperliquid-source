import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_storage_cache_load115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class ParityFlagTests(unittest.TestCase):
    """PF (parity of the low result byte) + JP/JNP/SETP per Intel SDM.

    Regression: flags_* never set pf and cond() had no 10/11 arm, so
    jp/jnp/setp/cmovp raised ToolError: unsupported condition 10.
    Sibling evm_*_115 emulators already model PF this way.
    """

    def make_machine(self, code, rax=0, rcx=0):
        m = target.Machine.__new__(target.Machine)
        m.image = FakeImage(code)
        m.cache = {}
        m.override = {}
        m.regs = [0] * 16
        m.xmm = [0] * 16
        m.regions = []
        m.stubs = {}
        m.words = {}
        m.steps = 0
        m.writes = set()
        m.stops = {}
        m.regs[0] = rax
        m.regs[1] = rcx
        m.cf = m.of = m.zf = m.sf = False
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
            (b"\x48\x85\xc0", 3, 0, True),        # test rax,rax 0b11 even
            (b"\x48\x85\xc0", 1, 0, False),       # test rax,rax 0b01 odd
            (b"\x48\x85\xc0", 0, 0, True),        # zero: even parity
            (b"\x48\x85\xc0", 0xFF00, 0, True),   # low byte 0x00 only
            (b"\x48\x85\xc0", 0x101, 0, False),   # low byte 0x01 only
            (b"\x48\x85\xc0", 0xFF, 0, True),     # 8 bits even
            (b"\x48\x31\xc0", 0x1234, 0, True),   # xor rax,rax -> 0
            (b"\x48\x01\xc8", 1, 2, True),        # add rax,rcx -> 3
            (b"\x48\x01\xc8", 1, 1, False),       # add rax,rcx -> 2
            (b"\x48\x29\xc8", 5, 2, True),        # sub rax,rcx -> 3
            (b"\x48\x39\xc8", 5, 3, False),       # cmp rax,rcx -> 2
            (b"\x84\xc0", 0x80, 0, False),         # test al,al odd
            (b"\x85\xc0", 0x103, 0, True),         # test eax,eax low 3
            (b"\x48\xff\xc0", 2, 0, True),        # inc rax -> 3
            (b"\x48\xff\xc8", 3, 0, False),       # dec rax -> 2
        ]
        for code, rax, rcx, pf in cases:
            with self.subTest(code=code.hex(), rax=hex(rax), rcx=hex(rcx)):
                self.check(code, rax, rcx, pf)

    def test_jp_and_setp_execute(self):
        # test rax,rax ; jp +0x10  (rax=3 -> PF=1, branch taken)
        m = self.make_machine(b"\x48\x85\xc0\x7a\x10", rax=3)
        nxt = m.step(m.image.base)
        self.assertEqual(m.step(nxt), nxt + 2 + 0x10)
        # test rax,rax ; jnp +0x10 (rax=1 -> PF=0, branch taken)
        m = self.make_machine(b"\x48\x85\xc0\x7b\x10", rax=1)
        nxt = m.step(m.image.base)
        self.assertEqual(m.step(nxt), nxt + 2 + 0x10)
        # test rax,rax ; setp al
        m = self.make_machine(b"\x48\x85\xc0\x0f\x9a\xc0", rax=3)
        nxt = m.step(m.image.base)
        m.step(nxt)
        self.assertEqual(m.regs[0] & 0xFF, 1)

    def test_reset_initialises_pf(self):
        m = target.Machine(FakeImage(b"\x90"))
        self.assertIs(m.pf, False)


if __name__ == "__main__":
    unittest.main()
