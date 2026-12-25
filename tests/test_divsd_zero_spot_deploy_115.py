import math, pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
cpu = types.ModuleType("decimal_scaled_u64")
cpu.U64 = (1 << 64) - 1; cpu.STACK = 0x100000; cpu.INPUT = 0x200000
cpu.RDX, cpu.RDI, cpu.R8 = 2, 7, 8
cpu.ToolError = type("ToolError", (Exception,), {})
cpu.Machine = object
sys.modules.setdefault("decimal_scaled_u64", cpu)
import spot_deploy_charge_115 as m
def run(left, right):
    mach = m.Machine.__new__(m.Machine)
    mach.image = types.SimpleNamespace(data=bytes([0xC1]) + bytes(15))
    mach.xmm = [struct.pack("<d", left) + b"\xAA" * 8] + [bytes(16)] * 15
    mach.operand = lambda insn: ("r", 1)
    mach.read = lambda operand, width: struct.unpack("<Q", struct.pack("<d", right))[0]
    insn = types.SimpleNamespace(modrm=0, rep=0xF2, wide16=False, rex=0)
    mach.two_byte(insn, (0x0F, 0x5E), 64, 0, 0)
    return struct.unpack("<d", mach.xmm[0][:8])[0], mach.xmm[0][8:]
class T(unittest.TestCase):
    def test_divsd_zero_divisor(self):
        # F2 0F 5E divsd: x/0 is signed infinity, 0/0 is NaN; the
        # high quadword is preserved. Python float division raised
        # ZeroDivisionError before the fix.
        self.assertEqual(run(1.0, 0.0), (math.inf, b"\xAA" * 8))
        self.assertEqual(run(1.0, -0.0)[0], -math.inf)
        zero = run(0.0, 0.0)[0]  # the default NaN of x86 is negative
        self.assertEqual((math.isnan(zero), math.copysign(1.0, zero)), (True, -1.0))
        self.assertEqual(run(6.0, 3.0)[0], 2.0)
if __name__ == "__main__":
    unittest.main()
