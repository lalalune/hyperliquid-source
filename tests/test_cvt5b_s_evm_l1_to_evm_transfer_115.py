import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_l1_to_evm_transfer_115 as target  # noqa: E402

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

class Cvt5bTests(unittest.TestCase):
    def lanes(self, value):
        return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(4)]

    def test_cvtdq2ps(self):
        import struct
        machine = make([0x0F, 0x5B, 0xCA])
        machine.xmm[2] = sum((v & 0xFFFFFFFF) << (32 * i)
                             for i, v in enumerate([1, -2, 16777217, -2147483648]))
        machine.step(0x1000)
        got = [struct.unpack("<f", struct.pack("<I", b))[0]
               for b in self.lanes(machine.xmm[1])]
        self.assertEqual(got, [1.0, -2.0, 16777216.0, -2147483648.0])

    def test_cvtps2dq_rounds_to_nearest_even(self):
        import struct
        machine = make([0x66, 0x0F, 0x5B, 0xCA])
        machine.xmm[2] = sum(
            struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
            for i, v in enumerate([1.5, 2.5, -1.5, -2.5]))
        machine.step(0x1000)
        self.assertEqual(self.lanes(machine.xmm[1]),
                         [2, 2, 0xFFFFFFFF, 0xFFFFFFFE])

    def test_cvttps2dq_truncates_and_indefinite(self):
        import struct
        machine = make([0xF3, 0x0F, 0x5B, 0xCA])
        machine.xmm[2] = sum(
            struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
            for i, v in enumerate([1.9, -2.9, float("nan"), 3.0e9]))
        machine.step(0x1000)
        self.assertEqual(self.lanes(machine.xmm[1]),
                         [1, 0xFFFFFFFE, 0x80000000, 0x80000000])

if __name__ == "__main__":
    unittest.main()
