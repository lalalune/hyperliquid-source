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

class PackArith58Tests(unittest.TestCase):
    def test_addps(self):
        machine = run([0x0F, 0x58, 0xCA],
                      f(1.0) | f(2.0) << 32 | f(3.0) << 64 | f(4.0) << 96,
                      f(10.0) | f(20.0) << 32 | f(30.0) << 64 | f(40.0) << 96)
        self.assertEqual(machine.xmm[1],
                         f(11.0) | f(22.0) << 32 | f(33.0) << 64 | f(44.0) << 96)

    def test_subpd_divpd(self):
        machine = run([0x66, 0x0F, 0x5C, 0xCA],
                      d(1.0) | d(4.0) << 64, d(3.0) | d(2.0) << 64)
        self.assertEqual(machine.xmm[1], d(-2.0) | d(2.0) << 64)
        machine = run([0x66, 0x0F, 0x5E, 0xCA],
                      d(1.0) | d(0.0) << 64, d(0.0) | d(0.0) << 64)
        self.assertEqual(machine.xmm[1] & ((1 << 64) - 1), d(float("inf")))
        self.assertEqual(machine.xmm[1] >> 64 >> 52 & 0x7FF, 0x7FF)

    def test_minps_nan_takes_source(self):
        machine = run([0x0F, 0x5D, 0xCA], f(float("nan")), f(2.0))
        self.assertEqual(machine.xmm[1] & 0xFFFFFFFF, f(2.0))

if __name__ == "__main__":
    unittest.main()
