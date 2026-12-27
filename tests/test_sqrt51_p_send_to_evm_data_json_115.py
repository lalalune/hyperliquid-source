import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import send_to_evm_data_json_115 as target  # noqa: E402

def run(code, xmm1, xmm2):
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    machine.regions = []
    machine.cache = {0x1000: target.decode(bytes(code), 0x1000)}
    machine.step(0x1000)
    return machine

def d(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

def f(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]

class Sqrt51Tests(unittest.TestCase):
    def test_sqrtps(self):
        machine = run([0x0F, 0x51, 0xCA], 0,
                      f(4.0) | f(9.0) << 32 | f(-1.0) << 64 | f(16.0) << 96)
        self.assertEqual(machine.xmm[1],
                         f(2.0) | f(3.0) << 32 | 0xFFC00000 << 64 | f(4.0) << 96)

    def test_sqrtpd(self):
        machine = run([0x66, 0x0F, 0x51, 0xCA], 0, d(9.0) | d(-4.0) << 64)
        self.assertEqual(machine.xmm[1], d(3.0) | 0xFFF8000000000000 << 64)

    def test_sqrtss_preserves_upper(self):
        machine = run([0xF3, 0x0F, 0x51, 0xCA],
                      0xDEADBEEF << 32 | 0x1234 << 64, f(16.0))
        self.assertEqual(machine.xmm[1],
                         0xDEADBEEF << 32 | 0x1234 << 64 | f(4.0))

    def test_sqrtsd_preserves_upper(self):
        machine = run([0xF2, 0x0F, 0x51, 0xCA],
                      0xDEADBEEF << 64, d(25.0))
        self.assertEqual(machine.xmm[1], 0xDEADBEEF << 64 | d(5.0))

if __name__ == "__main__":
    unittest.main()
