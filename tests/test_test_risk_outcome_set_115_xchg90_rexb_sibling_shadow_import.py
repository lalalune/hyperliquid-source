import importlib.util, os, pathlib, unittest
TOOL = "test_risk_outcome_set_115_xchg90_rexb"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types, io, tempfile

def _sib_src():
    return (
        "class Machine:\n"
        "    def __init__(self, img):\n"
        "        self.img = img\n"
        "        self.regs = [0] * 16\n"
        "    def step(self, va):\n"
        "        code = self.img.code(va, 8)\n"
        "        i = 0; width = 32; rex = 0\n"
        "        if code[i] == 0x66:\n"
        "            width = 16; i += 1\n"
        "        if 0x40 <= code[i] <= 0x4f:\n"
        "            rex = code[i]; i += 1\n"
        "            if rex & 8: width = 64\n"
        "        if code[i] == 0x90 and (rex & 1):\n"
        "            mask = (1 << width) - 1\n"
        "            a, b = self.regs[0], self.regs[8]\n"
        "            if width == 16:\n"
        "                self.regs[0] = (a & ~mask) | (b & mask)\n"
        "                self.regs[8] = (b & ~mask) | (a & mask)\n"
        "            else:\n"
        "                self.regs[0] = b & mask\n"
        "                self.regs[8] = a & mask\n"
    )

_sib = types.ModuleType("risk_outcome_set_115")
exec(_sib_src(), _sib.__dict__)
sys.modules["risk_outcome_set_115"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

_FAULTY = "class Machine:\n    def __init__(self, img): self.regs=[0]*16\n    def step(self, va): pass\n"

def _run_copy(shadow):
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        tools = root / "tools"; tools.mkdir()
        (tools / (TOOL + ".py")).write_bytes(_path.read_bytes())
        (tools / "risk_outcome_set_115.py").write_text(_sib_src())
        shadow_dir = root / "shadow"; shadow_dir.mkdir()
        (shadow_dir / "risk_outcome_set_115.py").write_text(_FAULTY)
        saved_path = list(sys.path)
        saved_mod = sys.modules.pop("risk_outcome_set_115", None)
        sys.path.append(str(tools))
        if shadow:
            sys.path.insert(0, str(shadow_dir))
        try:
            spec = importlib.util.spec_from_file_location("risk_copy", tools / (TOOL + ".py"))
            mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            suite = unittest.TestLoader().loadTestsFromTestCase(mod.TestRexB0x90Xchg)
            return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
        finally:
            sys.path[:] = saved_path
            sys.modules.pop("risk_outcome_set_115", None)
            if saved_mod is not None:
                sys.modules["risk_outcome_set_115"] = saved_mod

class T(unittest.TestCase):
    def test_shadow_sibling_cannot_win(self):
        self.assertTrue(_run_copy(True))
    def test_control(self):
        self.assertTrue(_run_copy(False))

if __name__ == "__main__":
    unittest.main()
