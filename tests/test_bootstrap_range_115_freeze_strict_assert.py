import importlib.util, os, pathlib, unittest
TOOL = "bootstrap_range_115_freeze"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import hashlib, json, struct, sys, tempfile, types
from pathlib import Path
_tmp = tempfile.mkdtemp()
_target = Path(_tmp) / "target.bin"
with open(_target, "wb") as fh:
    fh.truncate(105896032)
_h = hashlib.sha256()
for _ in range(105896032 // 1048576):
    _h.update(b"\0" * 1048576)
_h.update(b"\0" * (105896032 % 1048576))
_GOOD_SHA = _h.hexdigest()
class _Insn:
    def __init__(self, address, size):
        self.address = address; self.size = size
class _Image:
    def __init__(self, data):
        self.data = data
        self.slots = {0x64b92e8: 0, 0x64df6b8: 0}
    def fde_of(self, va):
        return (0x5a82670, 0x5a89535)
    def file_offset(self, va):
        return va - 0x5a82670 if 0x5a82670 <= va <= 0x5a89535 else 0
    def fetch(self, va):
        raise AssertionError("no selected instructions expected")
_cpu = types.SimpleNamespace(Image=_Image, U64=(1 << 64) - 1)
def _model(l, t):
    return "ok"
def _evaluate(image, l, t):
    return ("changed" if any(image.data[va - 0x5a82670] for va in (0x5a883a4, 0x5a8839f, 0x5a883bf, 0x5a83031, 0x5a83032)) else _model(l, t)), set()
_sib = types.ModuleType("bootstrap_range_115")
_sib.__all__ = ["TARGET", "SHA", "cpu", "struct", "hashlib", "json", "Path", "sys", "evaluate", "model", "ROOT"]
_sib.TARGET = _target; _sib.SHA = _GOOD_SHA; _sib.cpu = _cpu
_sib.struct = struct; _sib.hashlib = hashlib; _sib.json = json
_sib.Path = Path; _sib.sys = sys; _sib.evaluate = _evaluate
_sib.model = _model; _sib.ROOT = Path(_tmp)
sys.modules["bootstrap_range_115"] = _sib
_cap = types.ModuleType("capstone")
_cap.CS_ARCH_X86 = 3; _cap.CS_MODE_64 = 8
class _Cs:
    def __init__(self, arch, mode):
        pass
    def disasm(self, body, start):
        return [_Insn(start, len(body))]
_cap.Cs = _Cs
sys.modules["capstone"] = _cap
_counter = [0]
def _run_optimized():
    _counter[0] += 1
    outdir = Path(_tmp) / ("out%d" % _counter[0])
    sys.argv = ["freeze", str(outdir)]
    source = pathlib.Path(_path).read_text()
    code = compile(source, str(_path), "exec", optimize=2)
    exec(code, {"__name__": "__main__", "__file__": str(_path)})
    return outdir
sys.argv = ["freeze", str(Path(_tmp) / "out-load")]
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_validation_survives_optimized_mode(self):
        _sib.SHA = "0" * 64
        try:
            with self.assertRaises(ValueError):
                _run_optimized()
        finally:
            _sib.SHA = _GOOD_SHA
    def test_control(self):
        outdir = _run_optimized()
        self.assertTrue((outdir / "FREEZE.json").exists())
if __name__ == "__main__":
    unittest.main()
