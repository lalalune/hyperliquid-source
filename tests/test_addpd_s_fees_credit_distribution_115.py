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

class AddpdTests(unittest.TestCase):
    def test_packed_double_arithmetic(self):
        cases = ((0x58, [4.0, 6.0]), (0x59, [3.0, 8.0]),
                 (0x5C, [-2.0, -2.0]), (0x5D, [1.0, 2.0]),
                 (0x5E, [1.0 / 3.0, 2.0]), (0x5F, [3.0, 4.0]))
        for opcode, want in cases:
            machine = run([0x66, 0x0F, opcode, 0xCA],
                          [d(1.0), d(4.0)], [d(3.0), d(2.0)])
            got = [struct.unpack("<d", struct.pack("<Q", v))[0]
                   for v in machine.xmm[1]]
            self.assertEqual(got, want, hex(opcode))

    def test_min_max_nan_takes_source(self):
        for opcode in (0x5D, 0x5F):
            machine = run([0x66, 0x0F, opcode, 0xCA],
                          [d(float("nan")), d(1.0)], [d(2.0), d(float("nan"))])
            self.assertEqual(machine.xmm[1][0], d(2.0))
            self.assertNotEqual(machine.xmm[1][1] >> 52 & 0x7FF, 0)

    def test_divpd_by_zero(self):
        machine = run([0x66, 0x0F, 0x5E, 0xCA],
                      [d(1.0), d(0.0)], [d(0.0), d(0.0)])
        self.assertEqual(machine.xmm[1][0], d(float("inf")))
        self.assertEqual(machine.xmm[1][1] >> 52 & 0x7FF, 0x7FF)

if __name__ == "__main__":
    unittest.main()
