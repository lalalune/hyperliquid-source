import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re015_signed_action_rmp_115 as target  # noqa: E402

class FakeImage:
    def __init__(self, code):
        self._code = bytes(code) + bytes(16)
    def code(self, va, n):
        return self._code[:n]

def make(code):
    machine = target.Machine.__new__(target.Machine)
    machine.image = FakeImage(code)
    machine.override = {}
    machine.cache = {}
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.zf = machine.sf = machine.cf = machine.pf = False
    machine.regions = []
    machine.stubs = {}
    machine.words = {}
    machine.steps = 0
    machine.writes = set()
    machine.stops = {}
    return machine

class Sse266Tests(unittest.TestCase):
    def test_movmskpd(self):
        machine = make([0x66, 0x0F, 0x50, 0xCA])
        machine.regs[1] = 0xDEADBEEF
        machine.xmm[2] = (1 << 63) | (0 << 127)
        machine.step(0x1000)
        self.assertEqual(machine.regs[1], 1)
        machine = make([0x66, 0x0F, 0x50, 0xCA])
        machine.xmm[2] = (1 << 127)
        machine.step(0x1000)
        self.assertEqual(machine.regs[1], 2)

    def test_movmskps_unchanged(self):
        machine = make([0x0F, 0x50, 0xCA])
        machine.xmm[2] = (1 << 31) | (1 << 95)
        machine.step(0x1000)
        self.assertEqual(machine.regs[1], 0b0101)

    def test_andpd_orpd_andnpd(self):
        for code, want in (([0x66, 0x0F, 0x54, 0xCA], 0x0F0F),
                           ([0x66, 0x0F, 0x56, 0xCA], 0xFFFF),
                           ([0x66, 0x0F, 0x55, 0xCA], 0xF000),
                           ([0x0F, 0x55, 0xCA], 0xF000)):
            machine = make(code)
            machine.xmm[1] = 0xFF00
            machine.xmm[2] = 0x0FFF
            machine.step(0x1000)
            self.assertEqual(machine.xmm[1], want, code)

if __name__ == "__main__":
    unittest.main()
