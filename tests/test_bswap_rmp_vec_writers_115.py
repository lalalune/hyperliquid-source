import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import rmp_vec_writers_115 as target

class T(unittest.TestCase):
    """BSWAP r16 (66 0f c8+rd) has an undefined result (Intel SDM
    Vol. 2); this evaluator modelled it as a defined byte swap.
    It must be refused; BSWAP r32/r64 still work."""

    def step(self, bits, rax=0x1122334455667788):
        m = target.RMachine.__new__(target.RMachine)
        store = {0: rax}
        m.get = lambda reg, b: store[reg] & ((1 << b) - 1)
        m.put = lambda reg, b, v: store.__setitem__(reg, v)
        class Insn:
            rex = 0
        m.two_byte(Insn(), (0x0f, 0xc8), bits, 0, 0x1000)
        return store[0]
    def test_bswap_r16_refused(self):
        with self.assertRaises(Exception):
            self.step(16)
    def test_bswap_r32_r64_work(self):
        self.assertEqual(self.step(32), 0x88776655)
        self.assertEqual(self.step(64), 0x8877665544332211)

if __name__ == "__main__":
    unittest.main()
