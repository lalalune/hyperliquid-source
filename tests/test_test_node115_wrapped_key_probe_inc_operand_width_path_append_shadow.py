import importlib.util, os, pathlib, unittest
TOOL = "test_node115_wrapped_key_probe_inc_operand_width"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")

import sys, types
_SIB_SRC = (
 "def decode(data, base):\n"
 "    table = {'ffc0': ('inc', ['eax']), '41ffc1': ('inc', ['r9d']),\n"
 "             'ff4708': ('inc', ['m32[rdi+8]']), '48ffc0': ('inc', ['rax']),\n"
 "             '48ff4708': ('inc', ['m64[rdi+8]']), 'ffd0': ('call_indirect', ['rax']),\n"
 "             'ffe1': ('jmp_indirect', ['rcx']), 'ff5708': ('call_indirect', ['m64[rdi+8]']),\n"
 "             '41ffd4': ('call_indirect', ['r12'])}\n"
 "    key = data.hex()\n"
 "    if key not in table:\n"
 "        raise ValueError(key)\n"
 "    op, args = table[key]\n"
 "    return [dict(op=op, args=list(args))]\n"
)
_sib = types.ModuleType("node115_wrapped_key_probe")
exec(_SIB_SRC, _sib.__dict__)
sys.modules["node115_wrapped_key_probe"] = _sib
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

import io, tempfile
_FAULTY_SRC = "def decode(data, base):\n    return [dict(op='inc', args=['rax'])]\n"

def _run_copy(shadow):
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        tools = root / "tools"; tools.mkdir()
        (tools / (TOOL + ".py")).write_bytes(_path.read_bytes())
        (tools / "node115_wrapped_key_probe.py").write_text(_SIB_SRC)
        shadow_dir = root / "shadow"; shadow_dir.mkdir()
        (shadow_dir / "node115_wrapped_key_probe.py").write_text(_FAULTY_SRC)
        saved_path = list(sys.path)
        saved_mod = sys.modules.pop("node115_wrapped_key_probe", None)
        if shadow:
            sys.path.insert(0, str(shadow_dir))
        try:
            spec = importlib.util.spec_from_file_location("wrapped_copy", tools / (TOOL + ".py"))
            mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
            suite = unittest.TestLoader().loadTestsFromTestCase(mod.IncWidth)
            return unittest.TextTestRunner(stream=io.StringIO()).run(suite).wasSuccessful()
        finally:
            sys.path[:] = saved_path
            sys.modules.pop("node115_wrapped_key_probe", None)
            if saved_mod is not None:
                sys.modules["node115_wrapped_key_probe"] = saved_mod

class T(unittest.TestCase):
    def test_shadow_module_cannot_win(self):
        self.assertTrue(_run_copy(True))

    def test_control(self):
        self.assertTrue(_run_copy(False))

if __name__ == "__main__":
    unittest.main()
