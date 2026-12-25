import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re21_tx_admission115 as target  # noqa: E402


class FakeImage:
    def __init__(self, code, base=0x1000):
        self.base = base
        self.buf = bytes(code) + b"\x90" * 16

    def code(self, va, n):
        off = va - self.base
        return self.buf[off : off + n]


class Re21TxAdmissionShiftFlagsTests(unittest.TestCase):
    def step_code(self, code, rax=0, init_flags=(False, False, False, False)):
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
        m.cf, m.of, m.zf, m.sf = init_flags
        m.pf = False
        m.step(m.image.base)
        return m

    def test_shl_shr_rol_set_cf_and_1bit_of(self):
        m1 = self.step_code(b"\x48\xd1\xe0", rax=0x8000_0000_0000_0001)
        self.assertEqual(m1.regs[0], 2)
        self.assertIs(m1.cf, True)
        self.assertIs(m1.of, True)

        m2 = self.step_code(b"\x48\xd1\xe8", rax=0x8000_0000_0000_0001)
        self.assertEqual(m2.regs[0], 0x4000_0000_0000_0000)
        self.assertIs(m2.cf, True)
        self.assertIs(m2.of, True)

        m3 = self.step_code(b"\x48\xd1\xc0", rax=0x8000_0000_0000_0000)
        self.assertEqual(m3.regs[0], 1)
        self.assertIs(m3.cf, True)
        self.assertIs(m3.of, True)

        m4 = self.step_code(b"\x48\xc1\xe0\x00", rax=5, init_flags=(True, True, True, True))
        self.assertEqual((m4.cf, m4.of, m4.zf, m4.sf), (True, True, True, True))


if __name__ == "__main__":
    unittest.main()
