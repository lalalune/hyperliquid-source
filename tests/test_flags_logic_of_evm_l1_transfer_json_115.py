import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_l1_transfer_json_115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class FlagsLogicOverflowTests(unittest.TestCase):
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
        m.writes = 0
        m.stops = set()
        m.calls = []
        m.regs[0] = rax
        m.regs[1] = rcx
        m.cf = m.of = m.zf = m.sf = m.pf = True
        return m

    def test_test_and_xor_clear_of_to_false_for_jo_jno(self):
        # 48 85 C0 = test rax, rax -> CF=0, OF=0
        m = self.make_machine(b"\x48\x85\xc0", rax=5)
        m.step(m.image.base)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        self.assertIs(m.cond(0, 0x1003), False)  # jo
        self.assertIs(m.cond(1, 0x1003), True)   # jno

        # 48 31 C0 = xor rax, rax -> ZF=1, CF=0, OF=0
        m2 = self.make_machine(b"\x48\x31\xc0", rax=0x1234)
        m2.step(m2.image.base)
        self.assertIs(m2.of, False)
        self.assertIs(m2.cond(0, 0x1003), False)
        self.assertIs(m2.cond(1, 0x1003), True)

    def test_multibit_shift_still_leaves_of_undefined(self):
        # 48 C1 E0 02 = shl rax, 2 -> OF remains None
        m = self.make_machine(b"\x48\xc1\xe0\x02", rax=0x4000_0000_0000_0000)
        m.step(m.image.base)
        self.assertIsNone(m.of)


if __name__ == "__main__":
    unittest.main()
