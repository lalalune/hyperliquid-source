import importlib.util, os, pathlib, unittest
TOOL = "test_node115_config_trace_accumulator_imm32_sext"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_SIB_SRC = 'def decode(data, base):\n    kinds = {0x05: "add", 0x0d: "or", 0x15: "adc", 0x1d: "sbb",\n             0x25: "and", 0x2d: "sub", 0x35: "xor", 0x3d: "cmp", 0xa9: "test"}\n    rows, i = [], 0\n    while i < len(data):\n        start, rex, op66 = i, False, False\n        while data[i] in (0x48, 0x66):\n            if data[i] == 0x48:\n                rex = True\n            else:\n                op66 = True\n            i += 1\n        op = data[i]; i += 1\n        if op in kinds:\n            if op66:\n                imm = int.from_bytes(data[i:i + 2], "little"); i += 2; width = 16\n            elif rex:\n                imm = int.from_bytes(data[i:i + 4], "little", signed=True); i += 4; width = 64\n            else:\n                imm = int.from_bytes(data[i:i + 4], "little"); i += 4; width = 32\n            rows.append(dict(kind=kinds[op], width=width, size=i - start, immediate=imm))\n        elif op == 0x81:\n            i += 1\n            imm = int.from_bytes(data[i:i + 4], "little", signed=True); i += 4\n            rows.append(dict(kind="cmp", width=64, size=i - start, immediate=imm))\n        elif op in (0x3c, 0xa8):\n            imm = data[i]; i += 1\n            rows.append(dict(kind="cmp" if op == 0x3c else "test", width=8,\n                             size=i - start, immediate=imm))\n        else:\n            raise ValueError(hex(op))\n    return rows\n'
_sib = types.ModuleType("node115_config_trace")
exec(_SIB_SRC, _sib.__dict__)
sys.modules["node115_config_trace"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io, tempfile
_FAULTY_SRC = "def decode(data, base):\n    return [dict(kind='cmp', width=64, size=6, immediate=0)]\n"

def _run_copy(shadow):
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        tools = root / "tools"; tools.mkdir()
        (tools / (TOOL + ".py")).write_bytes(_path.read_bytes())
        (tools / "node115_config_trace.py").write_text(_SIB_SRC)
        shadow_dir = root / "shadow"; shadow_dir.mkdir()
        (shadow_dir / "node115_config_trace.py").write_text(_FAULTY_SRC)
        saved_path = list(sys.path)
        saved_mod = sys.modules.pop("node115_config_trace", None)
        if shadow:
            sys.path.insert(0, str(shadow_dir))
        try:
            spec = importlib.util.spec_from_file_location("cfg_copy", tools / (TOOL + ".py"))
            mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            suite = unittest.TestLoader().loadTestsFromTestCase(mod.AccumulatorImmediate)
            return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
        finally:
            sys.path[:] = saved_path
            sys.modules.pop("node115_config_trace", None)
            if saved_mod is not None:
                sys.modules["node115_config_trace"] = saved_mod

class T(unittest.TestCase):
    def test_shadow_module_cannot_win(self):
        self.assertTrue(_run_copy(True))

    def test_control(self):
        self.assertTrue(_run_copy(False))

if __name__ == "__main__":
    unittest.main()
