import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)
import unittest

# local_scan never disassembles; stub capstone only where it is absent
# so the scalar relation can be tested without the native decoder.
try:
    import capstone  # noqa: F401
except ModuleNotFoundError:
    import types
    _cs = types.ModuleType('capstone'); _xc = types.ModuleType('capstone.x86_const')
    _xc.X86_OP_IMM = _xc.X86_OP_MEM = _xc.X86_REG_RIP = 0
    _cs.x86_const = _xc
    sys.modules['capstone'] = _cs; sys.modules['capstone.x86_const'] = _xc

m=load('db_hub_key_static')
class T(unittest.TestCase):
    def test_impossible_continue_operand_is_refused(self):
        with self.assertRaises(ValueError):
            m.local_scan({'continue_comparison':2},[10,20],15)
    def test_ordinary_scan_still_continues(self):
        self.assertEqual(m.local_scan({'continue_comparison':1},[10,20],15),
                         {'index':1,'equal':False})
if __name__=='__main__': unittest.main()
