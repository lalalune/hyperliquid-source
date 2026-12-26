import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bole_rate115, funding_premium115, funding_rate115
TOOLS = (bole_rate115, funding_rate115, funding_premium115)
def run(tool, code, regs=None, xmm=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items(): machine.regs[reg] = value
    for reg, value in (xmm or {}).items(): machine.xmm[reg] = value
    machine.step(row)
    return machine

class MovdStoreTests(unittest.TestCase):
    def test_movd_store_and_load(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # movd eax, xmm1: low dword of xmm1, zero-extended into rax
                m = run(tool, "660f7ec8", regs={0: 0xFFFFFFFFFFFFFFFF}, xmm={1: 0xDEADBEEF12345678})
                self.assertEqual(m.regs[0], 0x12345678)
                # movd xmm0, ecx still loads and zeroes the upper bits
                m = run(tool, "660f6ec1", regs={1: 0x89ABCDEF}, xmm={0: (1 << 128) - 1})
                self.assertEqual(m.xmm[0], 0x89ABCDEF)
if __name__ == "__main__":
    unittest.main()
