import importlib.util, os, pathlib, unittest
TOOL = "exchange_freeze_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_cpu = types.ModuleType("decimal_scaled_u64")
_cpu.INPUT = 0x100000; _cpu.U64 = (1 << 64) - 1
_cpu.RSI = 6; _cpu.R15 = 15; _cpu.RSP = 4; _cpu.R13 = 13; _cpu.R14 = 14
_cpu.RBX = 3; _cpu.RBP = 5; _cpu.STACK = 0x200000
class _Image:
    def __init__(self, data=b""): self.data = data
class _Machine:
    def __init__(self, image): self.image = image; self.mem = {}
class _ToolError(Exception): pass
_cpu.Image = _Image; _cpu.Machine = _Machine; _cpu.ToolError = _ToolError
sys.modules["decimal_scaled_u64"] = _cpu
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _machine(self):
        mach = m.Machine(m.cpu.Image()); mach.case = m.CASES[0]; return mach
    def test_defect_put_outside_prelude_fields(self):
        mach = self._machine()
        with self.assertRaises(ValueError):
            m.put(mach, 0, 1)
        with self.assertRaises(ValueError):
            m.put(mach, m.OUT + 4, 1, 8)
        self.assertEqual(mach.mem, {})
    def test_control(self):
        mach = self._machine()
        m.put(mach, m.OUT, 0x55)
        self.assertEqual(mach.mem[m.OUT], 0x55)
        m.put(mach, m.CTX + m.CASES[0]["tag"], 1, 4)
        self.assertEqual(mach.mem[m.CTX + m.CASES[0]["tag"]], 1)
if __name__ == "__main__": unittest.main()
