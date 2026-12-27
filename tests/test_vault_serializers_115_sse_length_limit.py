import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import vault_serializers_115 as mod
def run(code):
    data = bytes.fromhex(code) + b"\x90" * 24
    row = mod.decode_with_packuswb(lambda va, n: data[:n], 0x1000)
    m = mod.JumpMachine.__new__(mod.JumpMachine)
    m.xmm = [0x0102030405060708090a0b0c0d0e0f10] * 16; m.regs = [0x1000] * 16
    return m.step(row)
class T(unittest.TestCase):
    def test_over_15_bytes_refused(self):
        for code in ['2e2e2e2e2e2e2e2e2e2e2e2e660f67c1', '666666666666666666666666660f67c1']:
            with self.assertRaises(Exception, msg=code):
                run(code)
        for code in ['660f67c1', '2e660f67c1', '2e2e2e2e2e2e2e2e2e2e2e660f67c1']:
            run(code)
if __name__ == "__main__":
    unittest.main()
