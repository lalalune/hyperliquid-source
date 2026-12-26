import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import funding_premium115, funding_rate115
TOOLS = (funding_rate115, funding_premium115)
def run(tool, code, regs=None, xmm=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items(): machine.regs[reg] = value
    for reg, value in (xmm or {}).items(): machine.xmm[reg] = value
    machine.step(row)
    return machine

class MovsxdTests(unittest.TestCase):
    def test_movsxd_without_rex_w(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "63c1", regs={0: 0xFFFFFFFFFFFFFFFF, 1: 0x80000001})
                self.assertEqual(m.regs[0], 0x80000001)  # r32 dest zero-extends
                m = run(tool, "6663c1", regs={0: 0xFFFFFFFFFFFF0000, 1: 0x12345678})
                self.assertEqual(m.regs[0], 0xFFFFFFFFFFFF5678)  # r16 dest keeps upper bits
                m = run(tool, "4863c1", regs={1: 0x80000001})
                self.assertEqual(m.regs[0], 0xFFFFFFFF80000001)  # REX.W sign-extends
if __name__ == "__main__":
    unittest.main()
