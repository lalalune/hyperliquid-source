import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re11_storage_account_extcodecopy115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class FlagsLogicOverflowTests(unittest.TestCase):
    """AND/OR/XOR/TEST clear OF (and CF) per Intel SDM Vol. 2.

    Regression: flags_logic() set of=None, so jo/jno after a logical
    instruction raised ToolError instead of reading OF=0.
    """

    def make_machine(self, code, rax=0, rcx=0):
        m = target.Machine.__new__(target.Machine)
        m.image = FakeImage(code)
        m.cache = {}
        m.override = {}
        m.seen = set()
        m.regs = [0] * 16
        m.xmm = [0] * 16
        m.regions = []
        m.stubs = {}
        m.words = {}
        m.steps = 0
        m.writes = set()
        m.stops = {}
        m.calls = []
        m.regs[0] = rax
        m.regs[1] = rcx
        # stale flags: a logical op must overwrite CF/OF, not inherit them
        m.cf = m.of = m.zf = m.sf = True
        return m

    def check_logic(self, code, rax, rcx, zf, sf):
        m = self.make_machine(code, rax=rax, rcx=rcx)
        m.step(m.image.base)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        self.assertIs(m.zf, zf)
        self.assertIs(m.sf, sf)
        self.assertIs(m.cond(0, 0x1000), False)  # jo not taken
        self.assertIs(m.cond(1, 0x1000), True)  # jno taken
        return m

    def test_logic_ops_clear_of(self):
        cases = [
            # (code, rax, rcx, zf, sf)
            (b"\x48\x85\xc0", 5, 0, False, False),  # test rax, rax
            (b"\x48\x85\xc0", 0, 0, True, False),  # test rax, rax (zero)
            (b"\x48\x85\xc0", 1 << 63, 0, False, True),  # test rax, rax (sign)
            (b"\x48\x31\xc0", 0x1234, 0, True, False),  # xor rax, rax
            (b"\x48\x21\xc8", 0xFF0F, 0x0FF0, False, False),  # and rax, rcx
            (b"\x48\x21\xc8", 0xF0F0, 0x0F0F, True, False),  # and rax, rcx -> 0
            (b"\x48\x09\xc8", 0xF000, 0x0F00, False, False),  # or rax, rcx
            (b"\x48\x09\xc8", 1 << 63, 0, False, True),  # or rax, rcx (sign)
            (b"\x85\xc0", 5, 0, False, False),  # test eax, eax
            (b"\x31\xc0", 0x1234, 0, True, False),  # xor eax, eax
            (b"\x21\xc8", 0xFF, 0x0F, False, False),  # and eax, ecx
            (b"\x09\xc8", 0, 0x8000_0000, False, True),  # or eax, ecx (sign)
            (b"\x84\xc0", 5, 0, False, False),  # test al, al
            (b"\x84\xc0", 0x80, 0, False, True),  # test al, al (sign)
            (b"\xa8\x0f", 0xF0, 0, True, False),  # test al, 0x0f
            (b"\xf6\xc0\x0f", 0xFF, 0, False, False),  # test al, 0x0f (f6 /0)
        ]
        for code, rax, rcx, zf, sf in cases:
            with self.subTest(code=code.hex(), rax=hex(rax), rcx=hex(rcx)):
                self.check_logic(code, rax, rcx, zf, sf)

    def test_shift_of_stays_unmodelled(self):
        # c1/d1 shifts do not define OF here; the logic fix must not
        # silently turn their OF into False.
        for code in (b"\x48\xc1\xe0\x02", b"\x48\xd1\xe0", b"\x48\xc1\xe8\x02"):
            with self.subTest(code=code.hex()):
                m = self.make_machine(code, rax=0x4000_0000_0000_0000)
                m.step(m.image.base)
                self.assertIsNone(m.of)


if __name__ == "__main__":
    unittest.main()
