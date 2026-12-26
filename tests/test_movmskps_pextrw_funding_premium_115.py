import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import funding_premium115 as tool
def run(tool, code, regs=None, xmm=None, flags=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items(): machine.regs[reg] = value
    for reg, value in (xmm or {}).items(): machine.xmm[reg] = value
    if flags is not None: machine.cf, machine.zf, machine.sf, machine.of, machine.pf = flags
    machine.step(row)
    return machine

class MovmskpsPextrwTest(unittest.TestCase):
    def test_movmskps(self):
        machine = run(tool, "0f50c1", xmm={1: 0x80000000000000008000000000000000})
        self.assertEqual(machine.regs[0], 0b1010)
    def test_pextrw(self):
        machine = run(tool, "660fc5c103", xmm={1: 0x0004000300020001})
        self.assertEqual(machine.regs[0], 4)
        machine = run(tool, "660fc5c100", xmm={1: 0x0004000300020001})
        self.assertEqual(machine.regs[0], 1)
    def test_memory_operands_rejected(self):
        for code in ("0f5008", "660fc50803"):
            with self.assertRaises(Exception):
                run(tool, code)
if __name__ == "__main__":
    unittest.main()
