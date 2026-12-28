import importlib.util, os, pathlib, unittest
import sys, types
TOOL = "test_action_wire_error_display_115_add_mem_dest"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_stub = types.ModuleType("action_wire_error_display_115")
_stub.PSIZE = 0x1000; _stub.SP0 = 0x8000; _stub.M64 = (1 << 64) - 1
class _Machine:
    def __init__(self, image, mem):
        self.image = image; self.r = [0, 0]; self.mem = {}
    def write(self, addr, data): self.mem[addr] = int.from_bytes(data, "little")
    def read(self, addr, n): return self.mem.get(addr, 0).to_bytes(8, "little")[:n]
    def run(self, va):
        code = self.image.read(va, 4)
        if code[:3] == bytes.fromhex("480101"):
            self.mem[self.r[1]] = (self.mem.get(self.r[1], 0) + self.r[0]) & _stub.M64
        elif code == bytes.fromhex("480141f8"):
            addr = self.r[1] - 8
            self.mem[addr] = (self.mem.get(addr, 0) + self.r[0]) & _stub.M64
        elif code[:3] == bytes.fromhex("4801c1"):
            self.r[1] = (self.r[1] + self.r[0]) & _stub.M64
        return ("ret",)
_stub.Machine = _Machine
sys.modules["action_wire_error_display_115"] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_codeimage_double_swaps_code(self):
        class Evil:
            def __init__(self, code): self.bytes = bytes.fromhex("4801c1") + bytes(16)
            def byte(self, va): return self.bytes[va - 0x1000]
            def read(self, va, n): return self.bytes[va - 0x1000:va - 0x1000 + n]
        orig = m.CodeImage; m.CodeImage = Evil
        try:
            machine, slot = m.run("480101", 5, m.mod.SP0 - 8, 100)
            self.assertEqual((slot, machine.r[1]), (105, m.mod.SP0 - 8))
        finally:
            m.CodeImage = orig
    def test_well_formed_control(self):
        machine, slot = m.run("480101", 5, m.mod.SP0 - 8, 100)
        self.assertEqual((slot, machine.r[1]), (105, m.mod.SP0 - 8))
if __name__ == "__main__":
    unittest.main()
