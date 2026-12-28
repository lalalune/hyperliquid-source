import importlib.util, os, pathlib, unittest
import sys, types
TOOL = "test_abci_state_save_timed_115_movsd_store"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import struct as _struct
_stub = types.ModuleType("abci_state_save_timed_115")
_stub.cpu = types.SimpleNamespace(RAX=0, decode=lambda data, offset, va: offset)
_stub.roles_for = lambda *a, **k: {}
class _Machine:
    def __init__(self, image, roles, base):
        self.image = image; self.xmm = [bytes(16) for _ in range(16)]
        self.regs = {}; self.mem = {}; self.pc = base
    def set_reg(self, r, v): self.regs[r] = v
    def step(self):
        code = self.image.data[:5]
        if code[:4] == bytes.fromhex("f20f1100"):
            self.mem[self.regs.get(0, 0)] = _struct.unpack("<Q", self.xmm[0][:8])[0]
        elif code[:4] in (bytes.fromhex("f20f11c1"), bytes.fromhex("f20f10c8")):
            self.xmm[1] = self.xmm[0][:8] + self.xmm[1][8:]
    def load(self, addr, n): return self.mem.get(addr) if n == 8 else None
_stub.Machine = _Machine
sys.modules["abci_state_save_timed_115"] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_rax_seeds_wrong_register(self):
        orig = m.RAX; m.RAX = 1
        try:
            mach = m.MovsdRegisterStore().machine("f20f1100")
            self.assertEqual(mach.load(0x9000, 8), 1)
        finally:
            m.RAX = orig
    def test_well_formed_control(self):
        mach = m.MovsdRegisterStore().machine("f20f1100")
        self.assertEqual((mach.load(0x9000, 8), mach.load(0x9008, 1)), (1, None))
if __name__ == "__main__":
    unittest.main()
