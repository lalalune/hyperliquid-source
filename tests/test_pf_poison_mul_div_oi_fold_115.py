import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import oi_fold_scale_115 as tool
def run(tool, code, regs=None, xmm=None, flags=None):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    for reg, value in (regs or {}).items(): machine.regs[reg] = value
    for reg, value in (xmm or {}).items(): machine.xmm[reg] = value
    if flags is not None: machine.cf, machine.zf, machine.sf, machine.of, machine.pf = flags
    machine.step(row)
    return machine

class PfPoisonOiFoldTest(unittest.TestCase):
    def test_mul_div_poison_pf(self):
        for code in ("48f7e1", "48f7e9", "48f7f1", "48f7f9"):
            machine = run(tool, code, regs={0: 100, 1: 7, 2: 0}, flags=(True,)*5)
            self.assertIsNone(machine.pf, code)
    def test_imul2_still_poisons_pf(self):
        machine = run(tool, "480fafc1", regs={0: 100, 1: 7}, flags=(True,)*5)
        self.assertIsNone(machine.pf)
        self.assertEqual(machine.regs[0], 700)
if __name__ == "__main__":
    unittest.main()
