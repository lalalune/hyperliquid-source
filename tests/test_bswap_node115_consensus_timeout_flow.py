import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node115_consensus_timeout_flow as target

class T(unittest.TestCase):
    """BSWAP r16 (66 0f c8+rd) has an undefined result (Intel SDM
    Vol. 2); this evaluator modelled it as a defined 16-bit byte
    swap. It must be refused; BSWAP r32/r64 still work."""
    def step(self, code, rax=0x1122334455667788):
        buf = bytes(code) + b"\x90" * 16
        ins = target.decode(lambda va, n: buf[:n], 0x1000)
        m = target.Machine.__new__(target.Machine)
        m.regs = [0] * 16; m.regs[0] = rax; m.intercepts = dict()
        m.step(ins)
        return m
    def test_bswap_r16_refused(self):
        with self.assertRaises(Exception):
            self.step(b"\x66\x0f\xc8")
    def test_bswap_r32_r64_work(self):
        self.assertEqual(self.step(b"\x0f\xc8").regs[0], 0x88776655)
        self.assertEqual(self.step(b"\x48\x0f\xc8").regs[0], 0x8877665544332211)
        self.assertEqual(self.step(b"\x66\x48\x0f\xc8").regs[0], 0x8877665544332211)

if __name__ == "__main__":
    unittest.main()
