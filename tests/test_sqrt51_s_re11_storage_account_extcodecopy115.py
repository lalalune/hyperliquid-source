import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_storage_account_extcodecopy115 as target  # noqa: E402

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

class Sqrt51Tests(unittest.TestCase):
    def test_sqrtps(self):
        import struct
        machine = make([0x0F, 0x51, 0xCA])
        machine.xmm[2] = sum(
            struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
            for i, v in enumerate([4.0, 2.0, -1.0, float("inf")]))
        machine.step(0x1000)
        got = [struct.unpack("<f", struct.pack(
            "<I", (machine.xmm[1] >> (32 * i)) & 0xFFFFFFFF))[0]
            for i in range(4)]
        self.assertEqual(got[0], 2.0)
        self.assertAlmostEqual(got[1], 1.4142135, places=6)
        self.assertEqual((machine.xmm[1] >> 64) & 0xFFFFFFFF, 0xFFC00000)
        self.assertEqual(got[3], float("inf"))

    def test_sqrtpd(self):
        import struct
        machine = make([0x66, 0x0F, 0x51, 0xCA])
        machine.xmm[2] = (struct.unpack("<Q", struct.pack("<d", 9.0))[0]
                          | struct.unpack("<Q", struct.pack("<d", -4.0))[0] << 64)
        machine.step(0x1000)
        self.assertEqual(struct.unpack(
            "<d", struct.pack("<Q", machine.xmm[1] & ((1 << 64) - 1)))[0], 3.0)
        self.assertEqual(machine.xmm[1] >> 64, 0xFFF8000000000000)

    def test_sqrtss_preserves_upper(self):
        import struct
        machine = make([0xF3, 0x0F, 0x51, 0xCA])
        machine.xmm[1] = 0xDEADBEEF << 32
        machine.xmm[2] = struct.unpack("<I", struct.pack("<f", 16.0))[0]
        machine.step(0x1000)
        self.assertEqual(machine.xmm[1] >> 32, 0xDEADBEEF)
        self.assertEqual(struct.unpack(
            "<f", struct.pack("<I", machine.xmm[1] & 0xFFFFFFFF))[0], 4.0)

    def test_sqrtsd_preserves_upper(self):
        import struct
        machine = make([0xF2, 0x0F, 0x51, 0xCA])
        machine.xmm[1] = 0xDEADBEEF << 64
        machine.xmm[2] = struct.unpack("<Q", struct.pack("<d", 25.0))[0]
        machine.step(0x1000)
        self.assertEqual(machine.xmm[1] >> 64, 0xDEADBEEF)
        self.assertEqual(struct.unpack(
            "<d", struct.pack("<Q", machine.xmm[1] & ((1 << 64) - 1)))[0], 5.0)

if __name__ == "__main__":
    unittest.main()
