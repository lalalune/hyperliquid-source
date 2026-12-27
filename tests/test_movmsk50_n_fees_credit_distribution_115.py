import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import fees_credit_distribution_115 as target  # noqa: E402

def run(code, xmm1, xmm2):
    insn = target.decode_one(bytes(code), 0, 0x1000)
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.xmm = [[0, 0] for _ in range(16)]
    machine.xmm[1] = list(xmm1)
    machine.xmm[2] = list(xmm2)
    machine.do_sse(insn)
    return machine

def d(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

def f(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]

class Movmsk50Tests(unittest.TestCase):
    def test_movmskps(self):
        machine = run([0x0F, 0x50, 0xCA], [0, 0],
                      [(1 << 31) | (1 << 63), (0 << 31) | (1 << 63)])
        self.assertEqual(machine.regs[1], 0b1011)

    def test_movmskpd(self):
        machine = run([0x66, 0x0F, 0x50, 0xCA], [0, 0], [1 << 63, 0])
        self.assertEqual(machine.regs[1], 1)
        machine = run([0x66, 0x0F, 0x50, 0xCA], [0, 0], [0, 1 << 63])
        self.assertEqual(machine.regs[1], 2)

if __name__ == "__main__":
    unittest.main()
