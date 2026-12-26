import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bole_rate115 as bole
import funding_rate115 as funding
import funding_premium115 as funding
def run(tool, code, regs=None, xmm=None, flags=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items(): machine.regs[reg] = value
    for reg, value in (xmm or {}).items(): machine.xmm[reg] = value
    if flags is not None: machine.cf, machine.zf, machine.sf, machine.of, machine.pf = flags
    machine.step(row)
    return machine

TOOLS = [bole, funding, funding]
ONE, TWO, SNAN = 0x3F800000, 0x40000000, 0x7FA00001
class PackedPsArithTest(unittest.TestCase):
    def lanes(self, value):
        return [(value >> (32 * i)) & 0xFFFFFFFF for i in range(4)]
    def test_addps_subps_mulps_divps(self):
        for tool in TOOLS:
            x = ONE | TWO << 32 | ONE << 64 | TWO << 96
            y = TWO | ONE << 32 | TWO << 64 | ONE << 96
            self.assertEqual(self.lanes(run(tool, "0f58c1", xmm={0: x, 1: y}).xmm[0]), [0x40400000] * 4)
            self.assertEqual(self.lanes(run(tool, "0f59c1", xmm={0: x, 1: y}).xmm[0]), [TWO] * 4)
            self.assertEqual(self.lanes(run(tool, "0f5cc1", xmm={0: x, 1: y}).xmm[0])[0], 0xBF800000)
            self.assertEqual(self.lanes(run(tool, "0f5ec1", xmm={0: x, 1: y}).xmm[0])[0], 0x3F000000)
    def test_minps_maxps_and_snan(self):
        for tool in TOOLS:
            machine = run(tool, "0f5dc1", xmm={0: ONE, 1: SNAN})
            self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x7FE00001)
            machine = run(tool, "0f5fc1", xmm={0: TWO, 1: ONE})
            self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, TWO)
            machine = run(tool, "0f58c1", xmm={0: SNAN, 1: ONE})
            self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x7FE00001)
    def test_divps_by_zero(self):
        for tool in TOOLS:
            machine = run(tool, "0f5ec1", xmm={0: ONE, 1: 0})
            self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x7F800000)
            machine = run(tool, "0f5ec1", xmm={0: 0, 1: 0})
            self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0xFFC00000)
if __name__ == "__main__":
    unittest.main()
