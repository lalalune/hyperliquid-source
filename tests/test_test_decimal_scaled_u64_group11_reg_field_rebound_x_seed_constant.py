import importlib.util, os, pathlib, unittest
import sys, types
TOOL = "test_decimal_scaled_u64_group11_reg_field"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_stub = types.ModuleType("decimal_scaled_u64")
_stub.RAX = 0; _stub.U64 = (1 << 64) - 1
class _ToolError(Exception): pass
_stub.ToolError = _ToolError
_stub.decode = lambda data, off, va: data[off:off + 8]
class _Machine:
    def __init__(self, image):
        self.image = image; self.regs = [0]; self.pc = 0
    def set_reg(self, r, v): self.regs[r] = v
    def step(self):
        code = self.image.fetch(self.pc)
        i = 0; rex = 0; op66 = False
        while code[i] in (0x66, 0x44, 0x48):
            if code[i] == 0x66: op66 = True
            else: rex = code[i]
            i += 1
        op, modrm = code[i], code[i + 1]
        if (modrm >> 3) & 7:
            raise _ToolError("group 11 reg")
        if op == 0xC6:
            self.regs[0] = (self.regs[0] & ~0xFF) | code[i + 2]
        elif rex == 0x48:
            self.regs[0] = int.from_bytes(code[i + 2:i + 6], "little", signed=True) & _stub.U64
        elif op66:
            self.regs[0] = (self.regs[0] & ~0xFFFF) | int.from_bytes(code[i + 2:i + 4], "little")
        else:
            self.regs[0] = int.from_bytes(code[i + 2:i + 6], "little")
_stub.Machine = _Machine
sys.modules["decimal_scaled_u64"] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_x_seed_changes_upper_bytes(self):
        orig = m.X; m.X = 0
        try:
            self.assertEqual(m.run("c6c005"), 0x1122334455667705)
        finally:
            m.X = orig
    def test_well_formed_control(self):
        self.assertEqual(m.run("c6c005"), 0x1122334455667705)
        self.assertEqual(m.run("c7c005000000"), 5)
if __name__ == "__main__":
    unittest.main()
