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

class Andn55Tests(unittest.TestCase):
    def test_andnps(self):
        machine = run([0x0F, 0x55, 0xCA],
                      0xFF00FF00FF00FF00FF00FF00FF00FF00,
                      (1 << 128) - 1)
        self.assertEqual(machine.xmm[1],
                         0x00FF00FF00FF00FF00FF00FF00FF00FF)

    def test_andnpd(self):
        machine = run([0x66, 0x0F, 0x55, 0xCA], (1 << 128) - 1, 0x1234)
        self.assertEqual(machine.xmm[1], 0)

if __name__ == "__main__":
    unittest.main()
