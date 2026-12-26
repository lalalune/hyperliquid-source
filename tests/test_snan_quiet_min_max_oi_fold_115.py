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

ONE64, SNAN64, QNAN64 = 0x3FF0000000000000, 0x7FF4000000000001, 0x7FF8000000000001
ONE32, SNAN32 = 0x3F800000, 0x7FA00001
class SnanQuietMinMaxTest(unittest.TestCase):
    def test_minsd_maxsd_quiet_snan(self):
        for code in ("f20f5dc1", "f20f5fc1"):
            machine = run(tool, code, xmm={0: ONE64, 1: SNAN64})
            self.assertEqual(machine.xmm[0] & ((1 << 64) - 1), 0x7FFC000000000001, code)
            machine = run(tool, code, xmm={0: SNAN64, 1: ONE64})
            self.assertEqual(machine.xmm[0] & ((1 << 64) - 1), ONE64, code)
    def test_minss_maxss_quiet_snan(self):
        for code in ("f30f5dc1", "f30f5fc1"):
            machine = run(tool, code, xmm={0: ONE32, 1: SNAN32})
            self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x7FE00001, code)
    def test_ordinary_min_max_unchanged(self):
        machine = run(tool, "f20f5dc1", xmm={0: ONE64, 1: 0x4000000000000000})
        self.assertEqual(machine.xmm[0] & ((1 << 64) - 1), ONE64)
        machine = run(tool, "f20f5fc1", xmm={0: ONE64, 1: QNAN64})
        self.assertEqual(machine.xmm[0] & ((1 << 64) - 1), QNAN64)
if __name__ == "__main__":
    unittest.main()
