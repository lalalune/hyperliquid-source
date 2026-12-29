import importlib.util, os, pathlib, unittest
TOOL = "test_order_value_lookups_115_sse_rex"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
def _decode(data, off, va):
    i, rex = off, 0
    while data[i] == 0x66 or 0x40 <= data[i] <= 0x4f:
        if 0x40 <= data[i] <= 0x4f:
            rex = data[i]
        i += 1
    assert data[i] == 0x0f
    op, modrm = data[i + 1], data[i + 2]
    return types.SimpleNamespace(length=i - off + 3, op=op,
        reg=((modrm >> 3) & 7) + (8 if rex & 4 else 0),
        rm=(modrm & 7) + (8 if rex & 1 else 0))
class _Machine:
    def __init__(self, image, slots):
        self.image, self.xmm = image, [bytes(16) for _ in range(16)]
        self.regs, self.pc = [0] * 16, 0
    def set_reg(self, r, v):
        self.regs[r] = v
    def get(self, r, w):
        return self.regs[r] & ((1 << w) - 1)
    def step(self):
        ins = self.image.fetch(self.pc)
        if ins.op == 0x74:
            self.xmm[ins.reg] = bytes(0xff if x == y else 0 for x, y in zip(self.xmm[ins.reg], self.xmm[ins.rm]))
        elif ins.op == 0xdb:
            self.xmm[ins.reg] = bytes(x & y for x, y in zip(self.xmm[ins.reg], self.xmm[ins.rm]))
        elif ins.op == 0xd7:
            self.regs[ins.reg] = sum(((b >> 7) & 1) << i for i, b in enumerate(self.xmm[ins.rm]))
        elif ins.op == 0x6e:
            self.xmm[ins.reg] = (self.regs[ins.rm] & 0xffffffff).to_bytes(4, "little") + bytes(12)
        else:
            raise ValueError(hex(ins.op))
        self.pc += ins.length
_sib = types.ModuleType("order_value_lookups_115")
_sib.Machine, _sib.RAX = _Machine, 0
_sib.cpu = types.SimpleNamespace(decode=_decode, R8=8)
sys.modules["order_value_lookups_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io
def _suite_ok():
    suite = unittest.TestLoader().loadTestsFromTestCase(m.SseRexRegisters)
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()

class T(unittest.TestCase):
    def test_rebound_fakeimage_double(self):
        class _Broken:
            def __init__(self, code):
                raise RuntimeError("rebound double")
        orig = m.FakeImage
        m.FakeImage = _Broken
        try:
            self.assertTrue(_suite_ok())
        finally:
            m.FakeImage = orig
    def test_control(self):
        self.assertTrue(_suite_ok())

if __name__ == "__main__":
    unittest.main()
