import importlib.util, os, pathlib, unittest
TOOL = "test_order_value_gate_115_xchg_r8_rax"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
_SIB_SRC = """
RAX = 0
class _Const:
    def __init__(self, v):
        self.v = v
const = _Const
class _Ins:
    pass
def decode(data, off, va):
    i, rex, op66 = off, 0, False
    while data[i] in (0x66, 0xf3) or 0x40 <= data[i] <= 0x4f:
        if data[i] == 0x66:
            op66 = True
        elif 0x40 <= data[i] <= 0x4f:
            rex = data[i]
        i += 1
    ins = _Ins(); ins.rex, ins.op66 = rex, op66
    if data[i] == 0x90:
        ins.op = "xchg" if rex & 1 else "nop"; i += 1
    elif data[i:i + 2] == b"\x0f\x1f":
        ins.op = "nop"; i += 2; modrm = data[i]; i += 1
        if modrm & 7 == 4:
            i += 1
        if modrm >> 6 == 1:
            i += 1
        elif modrm >> 6 == 2:
            i += 4
    else:
        raise ValueError(hex(data[i]))
    ins.length = i - off
    return ins
class Machine:
    def __init__(self, image, a, b):
        self.image, self.regs, self.pc = image, [_Const(0) for _ in range(16)], 0
    def step(self):
        ins = self.image.fetch(self.pc)
        if ins.op == "xchg":
            width = 16 if ins.op66 else 64 if ins.rex & 8 else 32
            mask = (1 << width) - 1
            a, b = self.regs[0].v, self.regs[8].v
            if width == 64:
                self.regs[0].v, self.regs[8].v = b, a
            elif width == 32:
                self.regs[0].v, self.regs[8].v = b & mask, a & mask
            else:
                self.regs[0].v = (a & ~mask) | (b & mask)
                self.regs[8].v = (b & ~mask) | (a & mask)
        self.pc += ins.length
"""
_sib = types.ModuleType("order_value_gate_115")
exec(_SIB_SRC, _sib.__dict__)
sys.modules["order_value_gate_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io, tempfile
_SHADOW_SRC = """
RAX = 0
class _Const:
    def __init__(self, v):
        self.v = v
const = _Const
def decode(data, off, va):
    raise RuntimeError("shadow module")
class Machine:
    def __init__(self, image, a, b):
        self.regs, self.pc = [_Const(0) for _ in range(16)], 0
    def step(self):
        raise RuntimeError("shadow module")
"""
def _run_copy(shadow):
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        tools_dir = root / "tools"; tools_dir.mkdir()
        (tools_dir / (TOOL + ".py")).write_bytes(_path.read_bytes())
        (tools_dir / "order_value_gate_115.py").write_text(_SIB_SRC)
        shadow_dir = root / "shadow"; shadow_dir.mkdir()
        (shadow_dir / "order_value_gate_115.py").write_text(_SHADOW_SRC)
        saved_path, saved_mod = list(sys.path), sys.modules.pop("order_value_gate_115", None)
        if shadow:
            sys.path.insert(0, str(shadow_dir))
        try:
            spec = importlib.util.spec_from_file_location("gate_copy", tools_dir / (TOOL + ".py"))
            mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            suite = unittest.TestLoader().loadTestsFromTestCase(mod.XchgR8Rax)
            return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
        finally:
            sys.path[:] = saved_path
            sys.modules.pop("order_value_gate_115", None)
            if saved_mod is not None:
                sys.modules["order_value_gate_115"] = saved_mod

class T(unittest.TestCase):
    def test_shadow_module_cannot_win(self):
        self.assertTrue(_run_copy(True))
    def test_control(self):
        self.assertTrue(_run_copy(False))

if __name__ == "__main__":
    unittest.main()
